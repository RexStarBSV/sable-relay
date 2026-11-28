import { EventEmitter } from 'node:events'
import { Peer, SessionManager, Utils, Random, PublicKey, createNonce, verifyNonce } from '@bsv/sdk'
import { KeyedTokenBucket, TokenBucket } from './rate-limit.js'

/**
 * BRC-103 mutual authentication over HTTP (BRC-104), server side.
 *
 * What comes from the SDK: the handshake (Peer.processInitialRequest, which makes the session),
 * SessionManager (storage), createNonce/verifyNonce, and the wallet's signature primitives. The
 * SDK Peer was written for one peer per transport and trusts the identity key written in a
 * general message, so the general-message check here is its own code, with the same crypto:
 *
 *   - the identity key in the header must be the key the session was opened with (the SDK Peer
 *     would report the header's key to its callback even when the signature was checked against
 *     another session's key);
 *   - a request id and a per-message nonce are accepted once per session (the SDK has no replay
 *     check for a general message);
 *   - sessions are capped, idle sessions expire, a session that has served its request budget is
 *     dropped so the client must handshake again (no unbounded replay memory);
 *   - handshakes are rate limited per source and in total.
 *
 * Nothing here grants any privilege. It answers one question: which identity key signed this
 * request. The policy (what that key may do) is in auth-policy.js.
 */

export const AUTH_VERSION = '0.1'
const HEX_PUB = /^0[23][0-9a-fA-F]{64}$/
const B64 = /^[A-Za-z0-9+/]+={0,2}$/
const SIG_HEX = /^[0-9a-fA-F]{16,150}$/

export class AuthError extends Error {
  constructor (status, code) { super(code); this.status = status; this.code = code }
}

/** SessionManager with a size cap (oldest idle session goes first) and idle expiry. */
export class CappedSessionManager extends SessionManager {
  constructor ({ maxSessions = 1000, ttlMs = 3600000, now = Date.now, onRemove = () => {} } = {}) {
    super()
    this.maxSessions = maxSessions
    this.ttlMs = ttlMs
    this.now = now
    this.onRemove = onRemove
  }

  addSession (session) {
    if (!this.sessionNonceToSession.has(session.sessionNonce)) {
      while (this.sessionNonceToSession.size >= this.maxSessions) this._evictOldest()
    }
    super.addSession(session)
  }

  _evictOldest () {
    let oldest = null
    for (const s of this.sessionNonceToSession.values()) if (!oldest || (s.lastUpdate || 0) < (oldest.lastUpdate || 0)) oldest = s
    if (oldest) this.removeSession(oldest)
    else this.sessionNonceToSession.clear()
  }

  /** In place: the SDK's version removes and re-adds, which would drop the replay memory of the session. */
  updateSession (session) {
    if (this.sessionNonceToSession.has(session.sessionNonce)) this.sessionNonceToSession.set(session.sessionNonce, session)
    else this.addSession(session)
  }

  removeSession (session) {
    super.removeSession(session)
    this.onRemove(session.sessionNonce)
  }

  /** Direct lookup by session nonce only (never by identity key), expired sessions removed. */
  live (sessionNonce) {
    const s = this.sessionNonceToSession.get(sessionNonce)
    if (!s) return undefined
    if (this.now() - (s.lastUpdate || 0) > this.ttlMs) { this.removeSession(s); return undefined }
    return s
  }

  sweepExpired () {
    for (const s of [...this.sessionNonceToSession.values()]) {
      if (this.now() - (s.lastUpdate || 0) > this.ttlMs) this.removeSession(s)
    }
  }
}

/** Utils.Writer helpers that write the BRC-104 payload exactly as the SDK's AuthFetch does. */
function writeHeaders (w, headers) {
  const list = [...headers].sort(([a], [b]) => a.localeCompare(b))
  w.writeVarIntNum(list.length)
  for (const [k, v] of list) {
    const kb = Utils.toArray(k, 'utf8')
    w.writeVarIntNum(kb.length)
    w.write(kb)
    const vb = Utils.toArray(v, 'utf8')
    w.writeVarIntNum(vb.length)
    w.write(vb)
  }
}

/**
 * The preimage a client signs for a request (BRC-104 section 6.8, as AuthFetch writes it).
 * @param {{ requestId: number[], method: string, pathname: string, search: string, headers: object, body: Buffer }} r
 */
export function requestPayload (r) {
  const w = new Utils.Writer()
  w.write(r.requestId)
  w.writeVarIntNum(r.method.length)
  w.write(Utils.toArray(r.method))
  if (r.pathname.length > 0) {
    const p = Utils.toArray(r.pathname)
    w.writeVarIntNum(p.length)
    w.write(p)
  } else w.writeVarIntNum(-1)
  if (r.search.length > 0) {
    const s = Utils.toArray(r.search)
    w.writeVarIntNum(s.length)
    w.write(s)
  } else w.writeVarIntNum(-1)
  const included = []
  for (const [k0, v0] of Object.entries(r.headers)) {
    const k = k0.toLowerCase()
    let v = Array.isArray(v0) ? v0.join(', ') : String(v0)
    if (k.startsWith('x-bsv-auth')) continue
    if (k.startsWith('x-bsv-') || k === 'authorization') included.push([k, v])
    else if (k === 'content-type') { v = v.split(';')[0].trim(); included.push([k, v]) }
  }
  writeHeaders(w, included)
  if (r.body && r.body.length > 0) {
    w.writeVarIntNum(r.body.length)
    w.write(Array.from(r.body))
  } else w.writeVarIntNum(-1)
  return w.toArray()
}

/**
 * The preimage the server signs for a response (BRC-104 section 6.9, as the SDK client rebuilds it:
 * an empty body is written as length 0).
 */
export function responsePayload ({ requestId, status, headers, body }) {
  const w = new Utils.Writer()
  w.write(requestId)
  w.writeVarIntNum(status)
  const included = []
  for (const [k0, v] of Object.entries(headers)) {
    const k = k0.toLowerCase()
    if ((k.startsWith('x-bsv-') || k === 'authorization') && !k.startsWith('x-bsv-auth')) included.push([k, Array.isArray(v) ? v.join(', ') : String(v)])
  }
  writeHeaders(w, included)
  w.writeVarIntNum(body.length)
  if (body.length > 0) w.write(Array.from(body))
  return w.toArray()
}

export class Brc104Server {
  /**
   * @param {object} o
   * @param {object} o.wallet  ProtoWallet on the bridge identity key
   * @param {string} o.identityKey  the bridge's identity public key (hex)
   * @param {object} [o.limits]
   * @param {number} [o.limits.maxSessions]
   * @param {number} [o.limits.sessionTtlSec]
   * @param {number} [o.limits.handshakesPerMinute]
   * @param {number} [o.limits.maxRequestsPerSession]
   * @param {() => number} [o.now]
   */
  constructor ({ wallet, identityKey, limits = {}, now = Date.now, isAllowlisted = () => false }) {
    this.wallet = wallet
    this.identityKey = identityKey
    this.now = now
    this.maxRequestsPerSession = limits.maxRequestsPerSession || 500
    // Total replay ids kept across all sessions (two per request). Over it, the oldest sessions are dropped.
    this.maxReplayIds = Number.isSafeInteger(limits.maxReplayIds) && limits.maxReplayIds > 0 ? limits.maxReplayIds : 200000
    this._totalIds = 0
    this.isAllowlisted = isAllowlisted
    const perMin = limits.handshakesPerMinute || 30
    this._srcBucket = new KeyedTokenBucket({ capacity: perMin, refillPerSec: perMin / 60 })
    this._allBucket = new TokenBucket({ capacity: perMin * 10, refillPerSec: (perMin * 10) / 60 })
    // Claimed identity keys on the operator's allowlist: their own bucket, so a flood from one source
    // (every Tor caller is 127.0.0.1) cannot lock them out. Claiming a key gains nothing without its private key.
    this._idBucket = new KeyedTokenBucket({ capacity: perMin, refillPerSec: perMin / 60 })
    this._seen = new Map() // sessionNonce -> Set of 'r:<requestId>' and 'n:<nonce>'
    this.sessions = new CappedSessionManager({
      maxSessions: limits.maxSessions || 1000,
      ttlMs: (limits.sessionTtlSec || 3600) * 1000,
      now,
      onRemove: (nonce) => { const set = this._seen.get(nonce); if (set) this._totalIds -= set.size; this._seen.delete(nonce) }
    })
    // Transport for the SDK Peer: the handshake answer is collected by the initial nonce of the request.
    this._waiters = new Map()
    const self = this
    this._transport = {
      async onData (cb) { self._deliver = cb },
      async send (msg) {
        const w = self._waiters.get(msg.yourNonce)
        if (w) w(msg)
      }
    }
    this.peer = new Peer(wallet, this._transport, undefined, this.sessions, false)
  }

  /** POST /.well-known/auth: the client's initialRequest in, the initialResponse out. */
  async handshake (msg, source = 'unknown') {
    const claimed = msg && typeof msg.identityKey === 'string' ? msg.identityKey.toLowerCase() : null
    if (claimed && HEX_PUB.test(claimed) && this.isAllowlisted(claimed)) {
      if (!this._idBucket.take(claimed, 1, this.now())) throw new AuthError(429, 'handshake_rate_limited')
    } else if (!this._allBucket.take(1, this.now()) || !this._srcBucket.take(source, 1, this.now())) throw new AuthError(429, 'handshake_rate_limited')
    if (!msg || typeof msg !== 'object' || msg.messageType !== 'initialRequest') throw new AuthError(400, 'only_initial_request_is_served')
    if (msg.version !== AUTH_VERSION) throw new AuthError(400, 'unsupported_version')
    if (typeof msg.identityKey !== 'string' || !HEX_PUB.test(msg.identityKey)) throw new AuthError(400, 'bad_identity_key')
    try { PublicKey.fromString(msg.identityKey) } catch { throw new AuthError(400, 'bad_identity_key') }
    const n = msg.initialNonce
    if (typeof n !== 'string' || n.length < 8 || n.length > 128 || !B64.test(n)) throw new AuthError(400, 'bad_nonce')
    if (this._waiters.has(n)) throw new AuthError(400, 'nonce_in_use')
    // No certificates are asked for or offered here.
    const clean = { version: msg.version, messageType: 'initialRequest', identityKey: msg.identityKey, initialNonce: n }
    let response = null
    this._waiters.set(n, (m) => { response = m })
    try { await this._deliver(clean) } finally { this._waiters.delete(n) }
    if (!response) throw new AuthError(401, 'handshake_failed')
    // The SDK stamps the session with the wall clock; use this server's clock so expiry is one clock.
    const made = this.sessions.sessionNonceToSession.get(response.initialNonce)
    if (made) made.lastUpdate = this.now()
    return response
  }

  /**
   * The cheap checks, before the body is read: the headers are well formed, the bridge issued the
   * session nonce, the session is live and was opened by the key the header names, and the request
   * id and message nonce are not ones already used. A caller without a live session never makes the
   * server buffer a body.
   * @param {object} h  request headers (lower case)
   * @returns {Promise<object>}
   * @throws {AuthError}
   */
  async precheck (h) {
    const one = (name) => { const v = h[name]; return typeof v === 'string' ? v.trim() : null }
    const version = one('x-bsv-auth-version')
    const identityKey = one('x-bsv-auth-identity-key')
    const nonce = one('x-bsv-auth-nonce')
    const yourNonce = one('x-bsv-auth-your-nonce')
    const sigHex = one('x-bsv-auth-signature')
    const requestIdB64 = one('x-bsv-auth-request-id')
    if (version !== AUTH_VERSION) throw new AuthError(401, 'unsupported_version')
    if (!identityKey || !HEX_PUB.test(identityKey)) throw new AuthError(401, 'bad_identity_key')
    if (!nonce || nonce.length > 128 || !B64.test(nonce)) throw new AuthError(401, 'bad_nonce')
    if (!yourNonce || yourNonce.length > 256 || !B64.test(yourNonce)) throw new AuthError(401, 'bad_your_nonce')
    if (!sigHex || !SIG_HEX.test(sigHex) || sigHex.length % 2 !== 0) throw new AuthError(401, 'bad_signature')
    if (!requestIdB64 || requestIdB64.length > 64 || !B64.test(requestIdB64)) throw new AuthError(401, 'bad_request_id')
    const requestId = Utils.toArray(requestIdB64, 'base64')
    if (requestId.length !== 32) throw new AuthError(401, 'bad_request_id')

    // The bridge issued this nonce.
    let issued = false
    try { issued = await verifyNonce(yourNonce, this.wallet) } catch { issued = false }
    if (!issued) throw new AuthError(401, 'unknown_session')
    const session = this.sessions.live(yourNonce)
    if (!session) throw new AuthError(401, 'unknown_session')
    // Spoofing guard: the key claimed must be the key this session was opened with.
    if (session.peerIdentityKey !== identityKey) throw new AuthError(401, 'identity_mismatch')

    // Replay: one request id and one message nonce, once per session.
    const seen = this._seen.get(session.sessionNonce)
    const rKey = `r:${requestIdB64}`
    const nKey = `n:${nonce}`
    if (seen && (seen.has(rKey) || seen.has(nKey))) throw new AuthError(401, 'replayed_request')
    if (seen && seen.size >= this.maxRequestsPerSession * 2) {
      this.sessions.removeSession(session)
      throw new AuthError(401, 'session_exhausted')
    }
    return { session, identityKey, nonce, sigHex, requestIdB64, requestId, rKey, nKey }
  }

  /**
   * Check the signature of a request that carries the x-bsv-auth-* headers.
   * @param {{ method: string, pathname: string, search: string, headers: object, body: Buffer, pre?: object }} r
   *   pre: the result of precheck(), when the caller already ran it
   * @returns {Promise<{ identityKey: string, requestId: string, session: object }>}
   * @throws {AuthError}
   */
  async verifyRequest (r) {
    const pre = r.pre || await this.precheck(r.headers)
    const { session, nonce, sigHex, requestIdB64, requestId, rKey, nKey } = pre
    const payload = requestPayload({ requestId, method: r.method, pathname: r.pathname, search: r.search, headers: r.headers, body: r.body })
    let valid = false
    try {
      ({ valid } = await this.wallet.verifySignature({
        data: payload,
        signature: Utils.toArray(sigHex, 'hex'),
        protocolID: [2, 'auth message signature'],
        keyID: `${nonce} ${session.sessionNonce}`,
        counterparty: session.peerIdentityKey
      }))
    } catch { valid = false }
    if (!valid) throw new AuthError(401, 'bad_signature')

    // Only a request whose signature verified burns its ids (a forged copy must not block the real one).
    let seen = this._seen.get(session.sessionNonce)
    if (!seen) { seen = new Set(); this._seen.set(session.sessionNonce, seen) }
    if (seen.has(rKey) || seen.has(nKey)) throw new AuthError(401, 'replayed_request') // lost a race with a twin
    if (!this.sessions.live(session.sessionNonce)) throw new AuthError(401, 'unknown_session') // evicted while verifying
    seen.add(rKey)
    seen.add(nKey)
    this._totalIds += 2
    session.lastUpdate = this.now()
    this._capReplayMemory(session)
    return { identityKey: session.peerIdentityKey, requestId: requestIdB64, session }
  }

  /** Bound the replay memory of all sessions together: drop the oldest other sessions first. */
  _capReplayMemory (keep) {
    while (this._totalIds > this.maxReplayIds) {
      let oldest = null
      for (const s of this.sessions.sessionNonceToSession.values()) {
        if (s === keep || !this._seen.has(s.sessionNonce)) continue
        if (!oldest || (s.lastUpdate || 0) < (oldest.lastUpdate || 0)) oldest = s
      }
      if (!oldest) { this.sessions.removeSession(keep); return }
      this.sessions.removeSession(oldest)
    }
  }

  /**
   * Headers that sign a response to a verified request.
   * @returns {Promise<object>} the x-bsv-auth-* headers to add
   */
  async signResponse (ctx, { status, headers, body }) {
    const nonce = Utils.toBase64(Random(32))
    const payload = responsePayload({ requestId: Utils.toArray(ctx.requestId, 'base64'), status, headers, body })
    const { signature } = await this.wallet.createSignature({
      data: payload,
      protocolID: [2, 'auth message signature'],
      keyID: `${nonce} ${ctx.session.peerNonce}`,
      counterparty: ctx.session.peerIdentityKey
    })
    return {
      'x-bsv-auth-version': AUTH_VERSION,
      'x-bsv-auth-identity-key': this.identityKey,
      'x-bsv-auth-nonce': nonce,
      'x-bsv-auth-your-nonce': ctx.session.peerNonce,
      'x-bsv-auth-signature': Utils.toHex(signature),
      'x-bsv-auth-request-id': ctx.requestId
    }
  }

  stats () { return { sessions: this.sessions.sessionNonceToSession.size, replayIds: this._totalIds } }
}

/**
 * A response that records what a route writes, so it can be signed and then sent.
 * Supports the parts of ServerResponse the routes use. Streaming (long-lived) writes are refused.
 */
export class CapturedResponse extends EventEmitter {
  constructor (maxBytes = 4194304) {
    super()
    this.statusCode = 200
    this.headersSent = false
    this._headers = {}
    this._chunks = []
    this._size = 0
    this._max = maxBytes
    this.finished = false
    this.overflow = false
    this.streaming = false
    this._done = new Promise(resolve => { this._finish = resolve })
  }

  setHeader (k, v) { this._headers[String(k).toLowerCase()] = v; return this }
  getHeader (k) { return this._headers[String(k).toLowerCase()] }
  removeHeader (k) { delete this._headers[String(k).toLowerCase()] }
  getHeaders () { return { ...this._headers } }
  hasHeader (k) { return String(k).toLowerCase() in this._headers }
  flushHeaders () { this.headersSent = true }
  writeHead (status, a, b) {
    this.statusCode = status
    const hdrs = typeof a === 'object' && a !== null && !Array.isArray(a) ? a : (b || {})
    for (const [k, v] of Object.entries(hdrs)) this._headers[k.toLowerCase()] = v
    this.headersSent = true
    if (String(this._headers['content-type'] || '').includes('text/event-stream')) this.streaming = true
    return this
  }

  write (chunk) {
    if (this.finished) return false
    if (chunk !== undefined && chunk !== null) {
      const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk))
      this._size += b.length
      if (this._size > this._max) { this.overflow = true; this._chunks = [] } else this._chunks.push(b)
    }
    this.headersSent = true
    return true
  }

  end (chunk) {
    if (this.finished) return this
    if (chunk !== undefined && chunk !== null) this.write(chunk)
    this.finished = true
    this.headersSent = true
    this._finish()
    this.emit('finish')
    return this
  }

  get body () { return Buffer.concat(this._chunks) }
  whenDone () { return this._done }
}
