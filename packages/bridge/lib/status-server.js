import os from 'node:os'
import { createServer } from 'node:http'
import { createHash, timingSafeEqual } from 'node:crypto'
import { isIP } from 'node:net'
import dns from 'node:dns/promises'
import { readFileSync, writeFileSync, renameSync } from 'node:fs'
import { readdir, stat } from 'node:fs/promises'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import https from 'node:https'
import { AsyncLocalStorage } from 'node:async_hooks'
import { spawn } from 'node:child_process'
import { parseTx, addressToHash160 } from './output-parser.js'
import { scanAddress } from './address-scanner.js'
import { handlePostData, handleGetTopics, handleGetData } from './data-endpoints.js'
import { createIdentityAnswer } from './identity.js'
import { anonymousStatus, anonymousDiscover } from './anonymous-view.js'
import { MeshSummary } from './mesh-summary.js'
import { statusBaseFor } from './endpoint-util.js'
import { validateAllTor } from './all-tor.js'
import { KNOWN_SEEDS } from './bsv-node-client.js'
import { createPaymentGate, normalizePath } from './x402-middleware.js'
import { createCombinedGate, paymentSchemes } from './payment-gate.js'
import { PaymentVerifier } from './payments-brc.js'
import { getIdentity } from './bridge-identity.js'
import { txidOfBytes, parseSubmission } from './tx-formats.js'
import { readRawBody } from './arc-endpoints.js'
import { KeyedTokenBucket } from './rate-limit.js'
import { PassThrough } from 'node:stream'
import { Brc104Server, CapturedResponse, AuthError } from './brc104-server.js'
import { AuthPolicy, isStreamPath } from './auth-policy.js'
import { handleWellKnownX402, buildBroadcastPrice } from './x402-endpoints.js'
import { ChainEndpoints } from './chain-endpoints.js'
import { ArcEndpoints } from './arc-endpoints.js'
import { arcRelayed, isNonPublicHost, runBroadcastWaterfall, strongBroadcast, networkLiveness, configureUpstream, getUpstream, wocFetchTx, configureFetch } from './broadcast-core.js'
import { proofToMerklePath, beefHex, beefBytes, atomicBeefBytes, fetchRawForBeef } from './merkle-formats.js'

export { arcRelayed }

/** Constant-time string comparison (hashes both sides so lengths do not leak). */
function safeEqual (a, b) {
  const ha = createHash('sha256').update(String(a)).digest()
  const hb = createHash('sha256').update(String(b)).digest()
  return timingSafeEqual(ha, hb)
}

// Raw-tx hex is ~2x the tx byte size; broadcast routes accept a larger body than control routes.
const PROXY_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
const STATUS_BROADCAST_MAX_BYTES = 24 * 1024 * 1024
const BROADCAST_RATE_MAX = 30          // requests per IP
const BROADCAST_RATE_WINDOW_MS = 60_000

// SSRF guard for /mesh/proxy: reject private / loopback / link-local / ULA / CGNAT / multicast /
// unspecified targets (v4 + v6). The mesh proxies READ-ONLY bridge endpoints, which are public IPs —
// nothing legitimate resolves into these ranges.
export function isBlockedIp (ip) {
  const a = String(ip).replace(/^::ffff:/i, '')
  const kind = isIP(a)
  if (kind === 4) {
    const o = a.split('.').map(Number)
    if (o.length !== 4 || o.some(n => !Number.isInteger(n))) return true
    if (o[0] === 0 || o[0] === 10 || o[0] === 127) return true
    if (o[0] === 169 && o[1] === 254) return true            // link-local
    if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true // RFC1918
    if (o[0] === 192 && o[1] === 168) return true            // RFC1918
    if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return true // CGNAT
    if (o[0] === 198 && (o[1] === 18 || o[1] === 19)) return true // 198.18.0.0/15 benchmarking
    if (o[0] === 192 && o[1] === 0 && o[2] === 0) return true // 192.0.0.0/24 IETF protocol assignments
    if (o[0] >= 224) return true                             // multicast / reserved
    return false
  }
  if (kind === 6) {
    const lo = a.toLowerCase()
    // Allow ONLY global-unicast 2000::/3 (first hextet 2 or 3); block ::1, ::, link-local
    // fe80::/10, ULA fc00::/7, multicast, etc.
    if (!/^[23]/.test(lo)) return true
    // 6to4 and Teredo live INSIDE global unicast and tunnel an embedded IPv4, so a
    // 2002:7f00:1:: / 2001:0::7f00:1 can reach private space — block both.
    if (lo.startsWith('2002:')) return true   // 6to4 (2002::/16)
    if (/^2001:0*:/.test(lo)) return true     // Teredo (2001:0::/32)
    return false
  }
  return true // not a valid IP literal → block
}

/**
 * StatusServer — public-facing HTTP server exposing bridge status and APIs.
 *
 * Started by `relay-bridge start`, queried by `relay-bridge status`.
 * Binds to 0.0.0.0 — accessible from outside the machine.
 * Operator-only endpoints are gated by statusSecret authentication.
 *
 * Endpoints:
 *   GET  /             — HTML dashboard (auto-refreshes every 5s)
 *   GET  /status       — JSON object with bridge state
 *   GET  /discover     — Known bridges in the mesh
 *   POST /broadcast    — Relay a raw transaction
 *   POST /data         — Submit a signed data envelope
 *   GET  /data/topics  — List topics with cached data
 *   GET  /data/:topic  — Query cached envelopes by topic
 */

const __dirname = dirname(fileURLToPath(import.meta.url))
const DASHBOARD_HTML = readFileSync(join(__dirname, '..', 'dashboard', 'index.html'), 'utf8')
const PKG_VERSION = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf8')).version
/**
 * Routes the restricted mesh listener (onion / VPS front) forwards to this server, running in
 * anonymous mode: never operator-authenticated, the x402 gate applies as on the status server.
 * Mount hook: add ['POST', '/v1/tx'] here when the ARC-shaped route exists.
 */
export const RESTRICTED_WALLET_ROUTES = [
  ['GET', '/identity'],
  ['GET', '/broadcast/price'],
  ['POST', '/api/broadcast']
]

/**
 * The per-source bucket for the pre-payment body peek. Behind a Tor onion service every caller shares
 * one source (127.0.0.1), so the default (arc.ratePerMinute 60 = 1 per second, burst 10) is about one
 * priced broadcast per second for all onion callers together. config.payments.peekPerMinute and
 * peekBurst size it for an onion listener.
 */
export function makePeekBucket (config) {
  const p = (config && config.payments) || {}
  const base = (config && config.arc && config.arc.ratePerMinute) || 60
  const perMin = Number.isFinite(p.peekPerMinute) && p.peekPerMinute > 0 ? p.peekPerMinute : base
  const burst = Number.isFinite(p.peekBurst) && p.peekBurst > 0 ? Math.floor(p.peekBurst) : Math.max(5, Math.floor(perMin / 6))
  return new KeyedTokenBucket({ capacity: burst, refillPerSec: perMin / 60 })
}

// The operator dashboard holds the statusSecret, so keep executable JS same-origin: no third-party script source
// (the dashboard no longer loads three.js or anything else from a CDN). 'unsafe-inline' stays for script because the
// dashboard builds markup with ~60 inline event handlers (onclick=...), which a hash or nonce cannot allow; style-src
// needs it for the inline style attributes. connect-src allows http(s) so the multi-bridge mesh view still reaches
// operator-configured bridge URLs (same-origin /mesh/proxy first); img-src allows http(s) for inscription thumbnails.
export const DASHBOARD_CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: http: https:; font-src 'self' data:; connect-src 'self' http: https:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
/**
 * True when a provider unspent entry may be treated as a P2PKH output.
 * WhatsOnChain marks bare P2PK / multisig outputs with `scriptType` and a `script`
 * hash; such entries are not spendable by a P2PKH-only wallet. When p2pkhScriptHex
 * is given, a present `script` hash must equal sha256(script) in either byte order.
 */
function isP2pkhUtxoEntry (u, p2pkhScriptHex) {
  if (!u || typeof u !== 'object') return false
  if (u.scriptType !== undefined && u.scriptType !== null) return false
  if (u.script !== undefined && u.script !== null && p2pkhScriptHex) {
    const h = createHash('sha256').update(Buffer.from(p2pkhScriptHex, 'hex')).digest()
    const got = String(u.script).toLowerCase()
    if (got !== h.toString('hex') && got !== Buffer.from(h).reverse().toString('hex')) return false
  }
  return true
}

export class StatusServer {
  /**
   * @param {object} opts
   * @param {number} [opts.port=9333] — HTTP port for status endpoint
   * @param {import('./peer-manager.js').PeerManager} [opts.peerManager]
   * @param {import('./header-relay.js').HeaderRelay} [opts.headerRelay]
   * @param {import('./tx-relay.js').TxRelay} [opts.txRelay]
   * @param {object} [opts.config] — Bridge config (pubkeyHex, endpoint, meshId)
   * @param {object} [opts.bsvNodeClient] — BSV P2P node client (2.26)
   * @param {object} [opts.store] — PersistentStore for wallet balance (2.27)
   * @param {object} [opts.addressWatcher] — AddressWatcher for local UTXO tracking
   */
  constructor (opts = {}) {
    this._port = opts.port || 9333
    this._peerManager = opts.peerManager || null
    this._headerRelay = opts.headerRelay || null
    this._txRelay = opts.txRelay || null
    this._dataRelay = opts.dataRelay || null
    this._config = opts.config || {}
    // Where config.json is loaded from and written back (defaultConfigDir), independent of dataDir (the data store).
    this._configDir = opts.configDir || join(os.homedir(), '.relay-bridge')
    // Endpoint shown in /status and /discover; leaf mode passes null. Defaults to config.endpoint.
    this._endpoint = opts.advertisedEndpoint !== undefined ? opts.advertisedEndpoint : (this._config.endpoint || null)
    // Further advertised endpoints (onion, VPS); shown in /status and /discover when present.
    this._endpoints = Array.isArray(opts.advertisedEndpoints) ? opts.advertisedEndpoints : []
    this._dialPolicy = opts.dialPolicy || null
    this._errorLog = typeof opts.errorLog === 'function' ? opts.errorLog : (...a) => console.error(...a)
    this._loggedOnce = new Set()
    this._securityWarnings = Array.isArray(opts.securityWarnings) ? opts.securityWarnings : []
    // Origin protection (onion-only bridge): a request that came through the restricted listener must not
    // cause this machine's IP to be tied to a transaction. For such requests there is no BSV P2P lookup or
    // relay and no mesh relay over a clear route, and the miner/explorer calls go through Tor or are refused.
    this._originProtect = opts.originProtect === true
    this._bindAddress = opts.bindAddress || null // resolved by the caller (loopback for an onion-only bridge)
    this._originCtx = new AsyncLocalStorage()
    this._torStatusCache = null
    this._scorer = opts.scorer || null
    this._peerHealth = opts.peerHealth || null
    this._bsvNodeClient = opts.bsvNodeClient || null
    this._teranodeClient = opts.teranodeClient || null
    this._p2pEnabled = opts.p2pEnabled !== false
    this._allTor = opts.allTor === true
    this._restartHook = typeof opts.restartHook === 'function' ? opts.restartHook : null // tests only; the default is the fixed systemctl command
    this._headerSource = opts.headerSource || null
    this._store = opts.store || null
    this._addressWatcher = opts.addressWatcher || null
    this._performOutboundHandshake = opts.performOutboundHandshake || null
    this._registeredPubkeys = opts.registeredPubkeys || null
    this._gossipManager = opts.gossipManager || null
    this._beaconStatus = opts.beaconStatus || null
    this._chainTracker = opts.chainTracker || null
    // ARC-shaped /v1 routes: on by default; config.arc.enabled = false turns them off.
    this._arcEndpoints = (this._config.arc && this._config.arc.enabled === false)
      ? null
      : new ArcEndpoints({
        config: this._config,
        store: this._store,
        txRelay: this._txRelay,
        getBsvNodeClient: () => this._bsvNodeClient,
        getBroadcastCtx: () => this._broadcastCtx(),
        chainTracker: this._chainTracker
      })
    // Chain-tracker routes: on by default; config.chainTracker.enabled = false turns them off.
    this._chainEndpoints = (this._chainTracker && !(this._config.chainTracker && this._config.chainTracker.enabled === false))
      ? new ChainEndpoints({
        tracker: this._chainTracker,
        config: this._config.chainTracker || {},
        getPeerCount: () => (this._bsvNodeClient
          ? this._bsvNodeClient.connectedCount || 0
          // No BSV P2P client: the header source's fresh state stands in (authenticated mesh peers plus the provider), 0 while stale.
          : (this._headerSource && typeof this._headerSource.voiceCount === 'function' && !this._headerSourceStatus().stale ? this._headerSource.voiceCount() : 0)),
        readBody: (req, max) => this._readBody(req, max)
      })
      : null
    this._startedAt = Date.now()
    this._server = null
    // Mesh summary cache: config.meshSummary.enabled = false turns it off. opts.meshSummary overrides parts (tests).
    const msCfg = (this._config.meshSummary && typeof this._config.meshSummary === 'object') ? this._config.meshSummary : {}
    const msOpt = opts.meshSummary || {}
    this._summaryAskedAt = 0
    this._meshSummary = msCfg.enabled === false ? null : new MeshSummary({
      getBridges: msOpt.getBridges || (() => this._summaryBridges()),
      // Feed each probe result to the gossip directory so a bridge we can never reach stops being re-advertised by us.
      isLongUnreachable: msOpt.isLongUnreachable || ((pk) => !!(this._gossipManager && typeof this._gossipManager.isLongUnreachable === 'function' && this._gossipManager.isLongUnreachable(pk))),
      onProbe: msOpt.onProbe || ((b, ok) => { if (this._gossipManager && typeof this._gossipManager.noteReachability === 'function') this._gossipManager.noteReachability(b.pubkeyHex, ok) }),
      fetchPeer: msOpt.fetchPeer || ((u, i) => this._peerFetch(u, i)),
      localCrawler: msOpt.localCrawler !== undefined ? msOpt.localCrawler : (() => this._localCrawlerSummary()),
      filePath: msOpt.filePath !== undefined ? msOpt.filePath : (this._config.dataDir ? join(this._config.dataDir, 'mesh-summary.json') : null),
      now: msOpt.now,
      // Idle unless Tor carries the calls, origin protection is on, or the dashboard asked for /mesh/summary in the last 10 minutes:
      // with the dashboard closed and no Tor, the clear IP does not contact gossip-supplied hosts every 30 s.
      isActive: msOpt.isActive || (() => !!(this._dialPolicy && this._dialPolicy.hasTor && this._dialPolicy.mode === 'all') || this._originProtect || (Date.now() - this._summaryAskedAt) < 10 * 60 * 1000),
      options: { intervalMs: msCfg.intervalMs, concurrency: msCfg.concurrency, ...(msOpt.options || {}) }
    })

    // Cleanup lifecycle (g-Gamma-flap-fix 2026-05-04):
    // _isShuttingDown is checked inside cleanup() to break out of the for-await
    // loop immediately on shutdown. _activeCleanup tracks the in-flight promise
    // so stop() can await it before letting the caller close the LevelDB.
    this._isShuttingDown = false
    this._activeCleanup = null
    this._txCleanupInterval = null

    // Job system for async actions (register, deregister)
    this._jobs = new Map()
    this._jobCounter = 0

    // Log ring buffer — max 500 entries
    this._logs = []
    this._logListeners = new Set()

    // Block SSE listeners — notified whenever bsvNodeClient.bestHeight advances
    // or when Teranode gossip delivers a block announcement (faster path).
    this._blockListeners = new Set()
    if (this._bsvNodeClient) {
      this._bsvNodeClient.on('block', (data) => {
        for (const listener of this._blockListeners) listener(data)
      })
    }

    if (this._headerSource && typeof this._headerSource.on === 'function') {
      this._headerSource.on('block', (data) => {
        for (const listener of this._blockListeners) listener(data)
      })
    }

    // Rejected-tx SSE listeners — notified on Teranode rejected-tx gossip events.
    // Gives Sable instant broadcast-failure signal (<1s vs 5-min ARC polling).
    this._rejectedTxListeners = new Set()

    // Wire Teranode events:
    //   rejected_tx → fan out to _rejectedTxListeners (new GET /rejected-txs SSE)
    //   block       → fan out to _blockListeners with source:'teranode' (faster than P2P)
    //   status      → update _lastMinerFeeRate for dynamic GET /fee-rate
    this._lastMinerFeeRate = null  // sat/byte from Teranode node_status; null = use static fallback
    if (this._teranodeClient) {
      this._teranodeClient.on('rejected_tx', ({ data }) => {
        const payload = data?.payload
        if (!payload?.TxID) return
        const event = `data: ${JSON.stringify({
          txid: payload.TxID,
          reason: payload.Reason || '',
          ts: Date.now()
        })}\n\n`
        for (const res of this._rejectedTxListeners) res.write(event)
      })

      this._teranodeClient.on('block', ({ data }) => {
        const height = data?.payload?.Height
        const hash = data?.payload?.Hash
        if (!height || !hash) return
        // Fan out to same /blocks SSE listeners — source field distinguishes from P2P
        const event = { height, hash, time: Date.now(), source: 'teranode' }
        for (const listener of this._blockListeners) listener(event)
      })

      this._teranodeClient.on('status', ({ data }) => {
        const feeRate = this._teranodeClient.getMinerFeeRate()
        if (feeRate !== null) this._lastMinerFeeRate = feeRate
      })
    }

    // SPV proof cache — keyed by txid; proofs are immutable once confirmed
    this._spvCache = new Map()
    this._maxLogs = 500

    // App monitoring state
    this._appChecks = new Map()
    this._requestTracker = new Map()
    this._appSSLCache = new Map()
    this._appBridgeDomains = new Set()
    this._appCheckInterval = null
    this._addressCache = new Map()
    if (this._config.apps) {
      for (const app of this._config.apps) {
        this._appChecks.set(app.url, { checks: [], lastError: null })
        if (app.bridgeDomain) {
          this._appBridgeDomains.add(app.bridgeDomain)
          this._requestTracker.set(app.bridgeDomain, { total: 0, endpoints: {}, lastSeen: null })
        }
        try { this._appBridgeDomains.add(new URL(app.url).hostname) } catch {}
      }
    }

    // x402 payment gate
    this._paymentGate = null
    // The upstream ARC/WoC calls in lib/broadcast-core.js go through the same provider route (Tor-only on a hidden path).
    this._fetchRoute = (u, i) => this._fetchProvider(u, i)
    configureFetch(this._fetchRoute)
    if (this._config.x402?.enabled && this._config.x402?.payTo && this._store) {
      try {
        const fetchTx = async (txid, opts) => {
          // Mesh-mempool bodies are never payment evidence: the proof tx is resolved only from a strong source below.
          // Try BSV P2P
          if (this._bsvNodeClient && !this._hidePath()) {
            try {
              const { rawHex } = await this._bsvNodeClient.getTx(txid, 5000)
              const p = parseTx(rawHex)
              return { txid: p.txid, vout: p.outputs.map(o => ({ satoshis: o.satoshis, scriptPubKey: { hex: o.scriptHex } })) }
            } catch {}
          }
          // WoC fallback
          return await wocFetchTx(txid, opts)
        }
        this._x402FetchTx = fetchTx // exposed for tests
        this._paymentGate = createPaymentGate(this._config, this._store, fetchTx)
        this._pruneClaims()
      } catch (err) {
        console.error('[x402] Failed to create payment gate:', err.message)
      }
    }
    // Upstream ARC / WhatsOnChain / network (config.upstream); a bad value stops the start.
    {
      const up = configureUpstream(this._config)
      console.log(`[upstream] network=${up.network} arc=${up.arcBaseUrl || 'off'} woc=${up.wocBaseUrl || 'off'}${up.allowInsecure ? ' ALLOW-INSECURE' : ''}`)
    }
    // BRC-121 and BRC-105 beside the x402 gate (on by default wherever the bridge already charges)
    this._payGate = null
    this._paymentVerifier = null
    this._peekBucket = null
    this._buildCombinedGate()
    // BRC-103/104 identity authentication, beside the status secret. On by default
    // (config.auth.brc104.enabled = false turns it off); needs the bridge key.
    this._authPolicy = new AuthPolicy(this._config)
    this._brc104 = null
    if (!(this._config.auth && this._config.auth.brc104 && this._config.auth.brc104.enabled === false)) {
      try {
        const identity = getIdentity(this._config)
        const a = this._config.auth || {}
        this._brc104 = new Brc104Server({
          wallet: identity.wallet,
          identityKey: identity.publicKeyHex,
          limits: { maxSessions: a.maxSessions, sessionTtlSec: a.sessionTtlSec, handshakesPerMinute: a.handshakesPerMinute, maxRequestsPerSession: a.maxRequestsPerSession, maxReplayIds: a.maxReplayIds },
          isAllowlisted: (key) => !!this._authPolicy.entry(key)
        })
      } catch (err) {
        console.error('[auth] BRC-104 not available:', err.message)
      }
    }
  }

  /**
   * Drop stale claims and old markers (at start, then hourly). Failures are logged, never swallowed.
   */
  _pruneClaims () {
    if (!this._store) return
    const graceSec = this._config.payments && Number.isFinite(this._config.payments.retryGraceSec) ? this._config.payments.retryGraceSec : 3600
    this._store.cleanupStaleClaims(300000, { graceMs: graceSec * 1000 }).catch(err => {
      console.error('[payments] claim sweep failed:', err && err.message)
    })
  }

  /** POST /.well-known/auth: the handshake. */
  async _brc104Handshake (req, res) {
    const fail = (status, code) => {
      res.writeHead(status, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ status: 'error', code, message: code }))
    }
    let msg
    try {
      const buf = await readRawBody(req, 16384)
      msg = JSON.parse(buf.toString('utf8'))
    } catch (e) {
      return fail(e && e.status === 413 ? 413 : 400, e && e.status === 413 ? 'too_large' : 'bad_json')
    }
    try {
      const out = await this._brc104.handshake(msg, req.socket?.remoteAddress || 'unknown')
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(out))
    } catch (e) {
      if (e instanceof AuthError) return fail(e.status, e.code)
      console.error('[auth] handshake error:', e && e.message)
      fail(500, 'internal_error')
    }
  }

  /**
   * A request that carries the BRC-104 headers: check the signature, run the normal route with the
   * response captured in memory and the verified key on the request, sign what the route wrote.
   */
  async _brc104Signed (req, res, url, path) {
    const fail = (status, code) => {
      res.writeHead(status, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ status: 'error', code, message: code }))
    }
    if (isStreamPath(path)) return fail(400, 'stream_route_needs_a_stream_token')
    // Cheap checks first: no live session, no body is read.
    let pre
    try {
      pre = await this._brc104.precheck(req.headers)
    } catch (e) {
      if (e instanceof AuthError) return fail(e.status, e.code)
      console.error('[auth] precheck error:', e && e.message)
      return fail(500, 'internal_error')
    }
    let body
    try {
      body = await readRawBody(req, path.startsWith('/v1/') && this._arcEndpoints ? this._arcEndpoints.maxBodyBytes : 1_048_576)
    } catch (e) {
      return fail(e && e.status === 413 ? 413 : 400, e && e.status === 413 ? 'too_large' : 'unreadable_body')
    }
    let ctx
    try {
      ctx = await this._brc104.verifyRequest({ method: req.method, pathname: url.pathname, search: url.search, headers: req.headers, body, pre })
    } catch (e) {
      if (e instanceof AuthError) return fail(e.status, e.code)
      console.error('[auth] verify error:', e && e.message)
      return fail(500, 'internal_error')
    }
    this._authPolicy.touch(ctx.identityKey)

    const inner = new PassThrough()
    inner.method = req.method
    inner.url = req.url
    inner.headers = { ...req.headers }
    inner.rawHeaders = req.rawHeaders
    inner.socket = req.socket
    inner.httpVersion = req.httpVersion
    inner._rawBody = body
    inner._identityKey = ctx.identityKey
    inner._brc104Inner = true
    inner.end(body)
    const cap = new CapturedResponse(4194304)
    try {
      await this._handleRequest(inner, cap)
    } catch (err) {
      if (!cap.headersSent) {
        const st = err && err.status ? err.status : 500
        cap.writeHead(st, { 'content-type': 'text/plain' })
        cap.end(st === 413 ? 'Payload Too Large' : 'Internal Server Error')
      }
    }
    if (!cap.finished) cap.end()
    if (cap.overflow || cap.streaming) {
      // The route ran and was paid for, but the answer cannot be signed: the payer got a 502, not the service.
      if (inner._paidBrc) {
        this._store.updateReceiveRecord(inner._paidBrc.txid, inner._paidBrc.vout, { outcome: 'failed-after-payment', httpStatus: 502 }).catch(err => {
          console.error('[payments] could not record the unsignable answer:', err && err.message)
        })
      }
      return fail(502, 'response_not_signable')
    }
    const status = cap.statusCode
    const headers = cap.getHeaders()
    const out = cap.body
    const authHeaders = await this._brc104.signResponse(ctx, { status, headers, body: out })
    res.writeHead(status, { ...headers, ...authHeaders, 'content-length': String(out.length) })
    res.end(out)
  }

  /**
   * Build the combined payment gate around the x402 gate. Only where the x402 gate already exists
   * (the bridge already charges); a bridge with no x402 section stays free. config.payments.brc121
   * and .brc105 = false turn a scheme off; both off leaves the x402 gate alone.
   */
  _buildCombinedGate () {
    this._payGate = null
    this._paymentVerifier = null
    const { brc121, brc105 } = paymentSchemes(this._config)
    if (!this._paymentGate || !this._store || !(brc121 || brc105)) return
    try {
      const identity = getIdentity(this._config)
      this._paymentVerifier = new PaymentVerifier({
        config: this._config,
        store: this._store,
        identity,
        getTracker: () => this._chainTracker,
        getBroadcastCtx: () => this._broadcastCtx()
      })
      this._payGate = createCombinedGate({
        config: this._config,
        store: this._store,
        legacyGate: this._paymentGate,
        verifier: this._paymentVerifier,
        identityKey: identity.publicKeyHex,
        brc121,
        brc105
      })
      this._peekBucket = makePeekBucket(this._config)
    } catch (err) {
      console.error('[payments] BRC payment gate not built:', err.message)
      this._payGate = null
      this._paymentVerifier = null
    }
  }

  /**
   * For a priced broadcast route, read the body once (bounded, rate limited) so the gate can see
   * which transaction the request is about (the grace window), and keep the bytes for the handler.
   * Anything that goes wrong leaves the request as it was: the gate then asks for payment as usual.
   * @returns {Promise<boolean>} false when the response was already sent (413)
   */
  async _peekUserTxid (req, path, res) {
    const routeKey = `POST:${path}`
    const priced = this._config.x402 && this._config.x402.endpoints && this._config.x402.endpoints[routeKey]
    if (!priced) return true
    const isArc = path === '/v1/tx'
    if (isArc && !this._arcEndpoints) return true
    if (!isArc && path !== '/broadcast' && path !== '/api/broadcast') return true
    const source = req.socket?.remoteAddress || 'unknown'
    if (!this._peekBucket.take(source)) {
      // Never skip the peek silently: without it the gate cannot see the txid, grants no grace, and an honest payer pays again.
      res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '1' })
      res.end(JSON.stringify({ error: 'rate_limited', message: 'too many broadcast requests from this source; retry shortly' }))
      return false
    }
    const max = isArc ? this._arcEndpoints.maxBodyBytes : 1_048_576
    let buf
    try {
      buf = req._rawBody !== undefined ? req._rawBody : await readRawBody(req, max)
    } catch (e) {
      res.writeHead(e && e.status === 413 ? 413 : 400, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: e && e.status === 413 ? 'Payload Too Large' : 'could not read the body' }))
      return false
    }
    req._rawBody = buf
    try {
      if (isArc) {
        const bytes = this._arcEndpoints._decodeBody(buf, req.headers['content-type'])
        const sub = parseSubmission(bytes, { structure: false })
        req._userTxid = sub.txid
        req._userTxids = [sub.txid, ...sub.ancestors.map(a => a.txid)]
      } else {
        const j = JSON.parse(buf.toString('utf8'))
        const hex = path === '/broadcast' ? j.rawHex : (j.rawTx || j.rawHex)
        if (typeof hex === 'string' && /^[0-9a-fA-F]+$/.test(hex) && hex.length % 2 === 0 && hex.length > 0) {
          req._userTxid = txidOfBytes(Buffer.from(hex, 'hex'))
          req._userTxids = [req._userTxid]
        }
      }
    } catch { /* not a transaction we can name: no grace, normal gate */ }
    return true
  }

  /** True when the current request is restricted and origin protection is on. */
  _hideOrigin () {
    const st = this._originCtx.getStore()
    return this._originProtect && !!(st && st.restricted)
  }

  /**
   * Whether this path must hide the origin: a restricted (onion/front) request, or any request on an onion-only bridge
   * that has a Tor route (an operator broadcast too). Without a Tor route an onion-only bridge is running under
   * tor.allowClearDial, the operator's explicit opt-out, and keeps the old direct paths.
   */
  _hidePath () {
    return this._hideOrigin() || (this._originProtect && !!(this._dialPolicy && this._dialPolicy.hasTor))
  }

  /** A mesh relay of a hidden-origin tx would go out over a clear route (any mode but tor.dial "all"). */
  _meshRelayUnsafe () {
    return this._hidePath() && !(this._dialPolicy && this._dialPolicy.mode === 'all' && this._dialPolicy.hasTor)
  }

  /** Raw tx hex from the configured WhatsOnChain, through the provider route (Tor-only on a hidden path); null when unavailable. */
  async _wocRawHex (id) {
    const base = getUpstream().wocBaseUrl
    if (!base) return null
    const r = await this._fetchProvider(`${base}/tx/${id}/hex`, { signal: AbortSignal.timeout(10_000) })
    return r.ok ? (await r.text()).trim() : null
  }

  /**
   * The context for lib/broadcast-core.js: on a hidden-origin path there is no BSV P2P step, and no mesh relay or
   * confirm gossip unless every mesh dial goes through Tor (the same rules as the onion-only refusals).
   */
  _broadcastCtx () {
    return {
      txRelay: this._meshRelayUnsafe() ? null : this._txRelay,
      bsvNodeClient: this._hidePath() ? null : this._bsvNodeClient
    }
  }

  /** The other bridges the mesh-summary refresher polls: the gossip directory entries that have a status URL. */
  _summaryBridges () {
    const out = []
    const seen = new Set()
    const self = this._config.pubkeyHex || null
    // includeUnreachable: the prober must keep trying bridges that were left out of /discover, or they could never come back
    for (const b of this.buildDiscover({ host: null, proto: 'http', authenticated: true, includeUnreachable: true }).bridges) {
      if (!b.statusUrl || (self && b.pubkeyHex === self)) continue
      let url = b.statusUrl.replace(/\/status$/, '')
      // buildDiscover's own entry has a placeholder host; skip anything pointing at ourselves
      try { const u = new URL(url); if (u.port === String(this._port) && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) continue } catch { continue }
      if (seen.has(url)) continue
      seen.add(url)
      out.push({ url, name: b.name || null, pubkeyHex: b.pubkeyHex || null })
    }
    return out
  }

  /** This bridge's own crawler (a local process on port 8053), or null. */
  async _localCrawlerSummary () {
    try {
      const hr = await fetch('http://localhost:8053/health', { signal: AbortSignal.timeout(2000) })
      const health = await hr.json()
      const pr = await fetch('http://localhost:8053/peers', { signal: AbortSignal.timeout(3000) })
      const peers = await pr.json()
      return { health: { available: true, ...health }, peers: Array.isArray(peers) ? peers : (peers.peers || []) }
    } catch { return null }
  }

  /** The /mesh/summary document for this caller. */
  async buildMeshSummary ({ authenticated = false, anonymous = false } = {}) {
    let self = await this.getStatus({ authenticated, anonymous })
    // The anonymous summary names no address at all: not a bridge endpoint, not an on-chain endpoint (those are in /discover).
    const noAddr = (st) => {
      const o = anonymousStatus(st)
      if (o.bridge) { delete o.bridge.endpoint; delete o.bridge.endpoints; if (o.bridge.beacon) delete o.bridge.beacon.onChainEndpoint }
      return o
    }
    if (anonymous) self = noAddr(self)
    const empty = { generatedAt: Date.now(), self, bridges: [], crawler: null, enabled: false }
    if (!this._meshSummary) return empty
    return { enabled: true, ...this._meshSummary.snapshot(anonymous ? { self, anonymous: true, hideUrls: true, filterStatus: noAddr } : { self }) }
  }

  /**
   * Decide how a call to another bridge leaves this machine, and refuse unsafe targets. Shared by /mesh/proxy and the
   * mesh-summary refresher, so both apply the same rules. Returns { deny: { status, error } } or { viaTor, fetchUrl, fetchOpts }.
   * Via Tor the name goes out as a name: this bridge resolves nothing locally (no DNS leak) and cannot pin an address, so
   * the public-host check is the guard on that path. On the direct path the host is resolved here, every address checked,
   * and the connection pinned to the validated IP (no DNS rebind); redirects are never followed.
   */
  async _prepareProxyTarget (t, targetUrl, authenticated) {
    const host = t.hostname.replace(/^\[|\]$/g, '') // strip IPv6 brackets
    const deny = (status, error) => ({ deny: { status, error } })
    const dp = this._dialPolicy
    const viaTor = this._hidePath() || !!(dp && dp.hasTor && (host.endsWith('.onion') || (dp.mode === 'all' && !isNonPublicHost(host))))
    let fetchUrl = targetUrl
    const fetchOpts = { signal: AbortSignal.timeout(8000), redirect: 'manual' } // never follow a redirect: a validated target could 302 to an internal address
    if (!authenticated) {
      // SSRF guard for an unauthenticated caller: public hosts only. The operator (authenticated) may proxy to a LAN bridge.
      const literal = isIP(host) !== 0
      if (isNonPublicHost(host) || (literal && isBlockedIp(host))) return deny(403, 'Proxying to private/loopback hosts requires authentication')
      if (!viaTor) {
        let addrs
        try {
          addrs = literal ? [{ address: host, family: isIP(host) }] : await dns.lookup(host, { all: true })
        } catch {
          return deny(502, 'Host resolution failed')
        }
        if (!addrs.length || addrs.some(a => isBlockedIp(a.address))) return deny(403, 'Target host not allowed')
        // https cannot be IP-pinned through fetch (the certificate binds to the name): refuse an https hostname.
        if (!literal && t.protocol === 'https:') return deny(403, 'https proxy target must be an IP')
        if (!literal) {
          const a0 = addrs[0]
          const u2 = new URL(targetUrl); u2.hostname = a0.family === 6 ? `[${a0.address}]` : a0.address
          fetchUrl = u2.toString()
          if (/^[a-z0-9.\-:[\]]+$/i.test(t.host)) fetchOpts.headers = { Host: t.host }
        }
      }
    }
    return { viaTor, fetchUrl, fetchOpts }
  }

  /**
   * fetch() to another bridge by the route _prepareProxyTarget chose, with the body read under a byte cap WHILE streaming
   * (default 4 MiB; init.maxBytes). Returns { ok, status, headers, buf, tooLarge, text(), json() }. Decided "via Tor" means
   * Tor or nothing: torOnlyFetch fails when there is no Tor route, it never falls back to a direct fetch.
   */
  async _proxyFetch (prep, init = {}) {
    const dp = this._dialPolicy
    const { maxBytes: mb, ...rest } = init
    const maxBytes = Number.isFinite(mb) && mb > 0 ? mb : PROXY_MAX_RESPONSE_BYTES
    const opts = { ...prep.fetchOpts, ...rest, maxBytes }
    if (prep.fetchOpts.headers || rest.headers) opts.headers = { ...(prep.fetchOpts.headers || {}), ...(rest.headers || {}) }
    let r
    if (prep.viaTor) {
      if (!(dp && dp.torOnlyFetch)) throw new Error('no Tor route configured (tor.socks)')
      r = await dp.torOnlyFetch(prep.fetchUrl, opts)
    } else {
      r = await (dp && dp.providerFetch ? dp.providerFetch(prep.fetchUrl, opts) : fetch(prep.fetchUrl, opts))
    }
    let buf
    let tooLarge = false
    const reader = r.body && r.body.getReader ? r.body.getReader() : null
    if (reader) {
      const parts = []
      let received = 0
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        received += value.length
        if (received > maxBytes) { tooLarge = true; try { await reader.cancel() } catch {} break }
        parts.push(Buffer.from(value))
      }
      buf = tooLarge ? Buffer.alloc(0) : Buffer.concat(parts)
    } else {
      const text = await r.text()
      if (Buffer.byteLength(text) > maxBytes) { tooLarge = true; buf = Buffer.alloc(0) } else buf = Buffer.from(text)
    }
    return {
      ok: r.ok, status: r.status, headers: r.headers, buf, tooLarge,
      text: async () => buf.toString('utf8'),
      json: async () => { if (tooLarge) throw new Error('response too large'); return JSON.parse(buf.toString('utf8')) }
    }
  }

  /** Guarded fetch to another bridge for the background refresher (unauthenticated rules: public hosts only). */
  async _peerFetch (url, init = {}) {
    let t
    try { t = new URL(url) } catch { throw new Error('invalid url') }
    if (t.protocol !== 'http:' && t.protocol !== 'https:') throw new Error('scheme not allowed')
    const prep = await this._prepareProxyTarget(t, url, false)
    if (prep.deny) throw new Error(prep.deny.error)
    return this._proxyFetch(prep, init)
  }

  /** fetch() for an HTTP provider (explorer, miner API): through Tor when the policy or origin protection says so. */
  _fetchProvider (url, init) {
    if (this._hidePath()) {
      if (!(this._dialPolicy && this._dialPolicy.hasTor) && !this._loggedOnce.has('no-tor')) {
        this._loggedOnce.add('no-tor')
        this._errorLog('[origin] a provider call for a restricted request was refused: no Tor route is configured (tor.socks), and a direct call would show this machine\'s IP')
      }
      return this._dialPolicy ? this._dialPolicy.torOnlyFetch(url, init) : Promise.reject(new Error('no Tor route configured (tor.socks)'))
    }
    return this._dialPolicy && this._dialPolicy.providerFetch ? this._dialPolicy.providerFetch(url, init) : fetch(url, init)
  }

  /**
   * Self beacon status: on-chain registration + gossip broadcast health.
   * `registered` comes from the startup beacon backfill; `broadcasting` is true when
   * we've announced recently AND have at least one connected peer to announce to.
   * @returns {{ registered: boolean, registrationTxid: string|null, onChainEndpoint: string|null, broadcasting: boolean, lastAnnounceAt: number|null, reach: number, checkedAt: number|null }}
   */
  _buildBeaconStatus () {
    const bs = this._beaconStatus || {}
    const lastAnnounceAt = this._gossipManager ? (this._gossipManager.lastAnnounceAt ?? null) : null
    const reach = this._peerManager ? this._peerManager.connectedCount() : 0
    const announceFresh = lastAnnounceAt != null && (Date.now() - lastAnnounceAt) < 120000 // within 2 announce cycles
    return {
      registered: !!bs.registered,
      registrationTxid: bs.registrationTxid || null,
      onChainEndpoint: bs.endpoint || null,
      broadcasting: announceFresh && reach > 0,
      lastAnnounceAt,
      reach,
      checkedAt: bs.checkedAt || null
    }
  }

  /**
   * Build the status object from current bridge state.
   * @param {object} [opts]
   * @param {boolean} [opts.authenticated=false] — Include operator-only fields
   * @returns {Promise<object>}
   */
  // On-disk size of dataDir in bytes. Recursive walk, cached for 60 s so a request never recomputes it; null when unavailable.
  async _dataDirSize () {
    const dir = this._config.dataDir
    if (!dir) return null
    const c = this._dirSizeCache
    if (c && Date.now() - c.at < 60000) return c.bytes
    if (c && c.pending) return c.bytes
    this._dirSizeCache = { at: c ? c.at : 0, bytes: c ? c.bytes : null, pending: true }
    let bytes = 0
    try {
      const walk = async (d) => {
        for (const e of await readdir(d, { withFileTypes: true })) {
          const p = join(d, e.name)
          if (e.isDirectory()) await walk(p)
          else if (e.isFile()) { try { bytes += (await stat(p)).size } catch {} }
        }
      }
      await walk(dir)
    } catch { bytes = null }
    this._dirSizeCache = { at: Date.now(), bytes }
    return bytes
  }

  async getStatus ({ authenticated = false, anonymous = false } = {}) {
    if (anonymous) return anonymousStatus(await this.getStatus({ authenticated: false }))
    const peers = []
    if (this._peerManager) {
      for (const [pubkeyHex, conn] of this._peerManager.peers) {
        const entry = {
          pubkeyHex,
          endpoint: conn.endpoint,
          connected: !!conn.connected
        }
        if (this._scorer) {
          entry.score = Math.round(this._scorer.getScore(pubkeyHex) * 100) / 100
          const metrics = this._scorer.getMetrics(pubkeyHex)
          if (metrics) {
            entry.scoreBreakdown = {
              uptime: Math.round(metrics.uptime * 100) / 100,
              responseTime: Math.round(metrics.responseTime * 100) / 100,
              dataAccuracy: Math.round(metrics.dataAccuracy * 100) / 100,
              stakeAge: Math.round(metrics.stakeAge * 100) / 100,
              raw: metrics.raw
            }
          }
        }
        if (this._peerHealth) {
          entry.health = this._peerHealth.getStatus(pubkeyHex)
        }
        peers.push(entry)
      }
    }

    const status = {
      bridge: {
        name: this._config.name || null,
        version: PKG_VERSION,
        pubkeyHex: this._config.pubkeyHex || null,
        meshId: this._config.meshId || null,
        endpoint: this._endpoint,
        ...(this._endpoints.length ? { endpoints: this._endpoints } : {}),
        ...(this._securityWarnings.length ? { warnings: this._securityWarnings } : {}),
        uptimeSeconds: Math.floor((Date.now() - this._startedAt) / 1000),
        beacon: this._buildBeaconStatus(),
        // What this bridge offers beyond the base API; upstream bridges lack the field.
        brc: { arc: !!this._arcEndpoints, chainTracker: !!this._chainEndpoints, spvFormats: !(this._config.spv && this._config.spv.formats === false), payments: this._paymentList(), auth: this._authList() }
      },
      peers: {
        connected: this._peerManager ? this._peerManager.connectedCount() : 0,
        list: peers
      },
      headers: {
        bestHeight: this._headerRelay ? this._headerRelay.bestHeight : -1,
        bestHash: this._headerRelay ? this._headerRelay.bestHash : null,
        count: this._headerRelay ? this._headerRelay.headers.size : 0
      },
      txs: {
        mempool: this._txRelay ? this._txRelay.mempool.size : 0,
        known: this._txRelay ? this._txRelay.knownTxids.size : 0,
        seen: this._txRelay ? this._txRelay.seen.size : 0
      },
      bsvNode: {
        enabled: this._p2pEnabled && !!this._bsvNodeClient,
        connected: this._bsvNodeClient ? this._bsvNodeClient.connectedCount > 0 : false,
        peers: this._bsvNodeClient ? this._bsvNodeClient.connectedCount : 0,
        height: this._bsvNodeClient ? this._bsvNodeClient.bestHeight : null,
        peerList: this._bsvNodeClient ? this._bsvNodeClient.peerList : []
      },
      // chain — PoW-validated tip from real BSV P2P peers, with staleness timestamp.
      // Use this for all security-critical height decisions (expiry, OP-CLTV, CONF_DEPTH).
      // Do NOT use headers.bestHeight — it comes from federation gossip with no PoW validation.
      chain: this._bsvNodeClient ? {
        height:      this._bsvNodeClient.bestHeight,
        hash:        this._bsvNodeClient.bestHash,
        lastBlockAt: this._bsvNodeClient.lastHeightAt
      } : this._chainFromTracker(),
      // Where headers come from (bsv p2p, or mesh + provider with BSV P2P off), how old, and whether they are stale.
      headerSource: this._headerSourceStatus(),
      allTor: this._allTor,
      dnsSeeds: Array.isArray(this._config.dnsSeeds) && this._config.dnsSeeds.length ? this._config.dnsSeeds.filter(s => KNOWN_SEEDS.includes(s)) : [...KNOWN_SEEDS].sort((a, b) => (a === 'seed.indelible.one' ? -1 : b === 'seed.indelible.one' ? 1 : 0)),
      knownDnsSeeds: [...KNOWN_SEEDS],
      // Non-secret Tor state (no probe, no port): whether Tor is configured and the dial mode. Whether the SOCKS
      // port answers stays operator-only (transports.tor.reachable). leaf: all-Tor and no inbound endpoint.
      tor: { configured: !!(this._dialPolicy && this._dialPolicy.hasTor), dial: this._dialPolicy ? this._dialPolicy.mode : 'off' },
      leaf: this._allTor === true && !this._endpoint && !this._endpoints.length,
      teranode: this._teranodeClient ? this._teranodeClient.getStatus() : { enabled: false },
      system: {
        totalMemMB: Math.round(os.totalmem() / 1048576),
        freeMemMB: Math.round(os.freemem() / 1048576),
        usedMemMB: Math.round((os.totalmem() - os.freemem()) / 1048576),
        processRssMB: Math.round(process.memoryUsage.rss() / 1048576),
        cpuCount: os.cpus().length,
        loadAvg: os.loadavg().map(v => Math.round(v * 100) / 100),
        platform: os.platform(),
        arch: os.arch(),
        nodeVersion: process.version,
        osUptime: Math.floor(os.uptime())
      }
    }

    // Operator-only fields
    if (authenticated) {
      status.operator = true
      status.transports = { tor: await this._torStatus() }
      status.bridge.upstream = { ...getUpstream() }
      status.bridge.domains = this._config.domains || []
      try {
        const { PrivateKey } = await import('@bsv/sdk')
        status.bridge.address = PrivateKey.fromWif(this._config.wif).toPublicKey().toAddress()
      } catch {
        status.bridge.address = this._config.address || null
      }
      status.wallet = { balanceSats: null, utxoCount: 0 }
      if (this._store) {
        try { status.wallet.balanceSats = await this._store.getBalance() } catch {}
        try { status.wallet.utxoCount = (await this._store.getUnspentUtxos()).length } catch {}
        try { const u = await this._store.getUnsweptTotals(); status.wallet.unsweptSats = u.sats; status.wallet.unsweptCount = u.count } catch {}
      }
      if (this._brc104) status.auth = { brc104: this._brc104.stats(), allowlist: this._authPolicy.summary() }
      status.capabilities = this._capabilities(status)
      // Operator-only: data on this machine and process facts (not in the anonymous allowlist).
      status.storage = { dataDir: await this._dataDirSize() }
      status.process = { rssBytes: process.memoryUsage().rss, uptimeSeconds: Math.floor(process.uptime()) }
    }

    return status
  }

  /** Operator-only capability summary. A flag is true only when its code path is wired; BRC-101 and SHIP/SLAP have none here. */
  _capabilities (status) {
    const sch = this._payGate ? paymentSchemes(this._config) : { brc121: false, brc105: false }
    const x = this._config.x402 || {}
    return {
      configured: Array.isArray(this._config.capabilities) ? this._config.capabilities.slice(0, 16).map(String) : [],
      payment: { supported: !!this._paymentGate, enabled: !!(x.enabled && x.payTo), schemes: this._paymentList() },
      brc121: { supported: !!this._payGate, enabled: !!sch.brc121 },
      brc105: { supported: !!this._payGate, enabled: !!sch.brc105 },
      brc104: { supported: !!this._brc104, enabled: !!this._brc104 },
      brc101: { supported: false },
      overlay: { supported: false },
      shipSlap: { supported: false },
      leaf: { supported: status.leaf === true },
      allTor: { supported: this._allTor === true }
    }
  }

  /** Tor state for the operator view: configured, mode, SOCKS port reachable (cached 15 s). */
  async _torStatus () {
    if (!this._dialPolicy) return { configured: false, dial: 'off', reachable: false }
    const now = Date.now()
    if (this._torStatusCache && now - this._torStatusCache.at < 15000) return this._torStatusCache.value
    const value = await this._dialPolicy.status()
    if (this._torStatusCache && this._torStatusCache.value.reachable && !value.reachable && value.configured) {
      console.log('[tor] the SOCKS port stopped answering; onion dials will fail until it is back')
    }
    this._torStatusCache = { at: now, value }
    return value
  }

  /**
   * The public /discover document: self plus the gossip directory.
   * @param {{ host?: string, proto?: string, authenticated?: boolean, anonymous?: boolean }} ctx (anonymous: explicit allowlist view for tunnels)
   */
  buildDiscover ({ host, proto = 'http', authenticated = false, anonymous = false, includeUnreachable = false } = {}) {
    const bridges = []
    // Self — name (operator label) is operator-only; statusUrl is derived from public endpoint data.
    const selfStatusUrl = proto + '://' + (host || '127.0.0.1:' + this._port) + '/status'
    const selfEntry = { pubkeyHex: this._config.pubkeyHex || null, endpoint: this._endpoint, ...(this._endpoints.length ? { endpoints: this._endpoints } : {}), meshId: this._config.meshId || null, statusUrl: selfStatusUrl }
    if (authenticated) selfEntry.name = this._config.name || null
    bridges.push(selfEntry)
    // Gossip directory (all known peers)
    if (this._gossipManager) {
      for (const peer of this._gossipManager.getDirectory({ includeUnreachable })) {
        const entry = { pubkeyHex: peer.pubkeyHex, endpoint: peer.endpoint, ...(peer.endpoints && peer.endpoints.length ? { endpoints: peer.endpoints } : {}), meshId: peer.meshId || null }
        const base = peer.statusPort ? null : statusBaseFor(peer.endpoint)
        if (peer.statusPort) {
          try { entry.statusUrl = 'http://' + new URL(peer.endpoint).hostname + ':' + peer.statusPort + '/status' } catch {}
        } else if (base) {
          entry.statusUrl = base + '/status'
        }
        bridges.push(entry)
      }
    }
    const doc = { count: bridges.length, bridges }
    return anonymous ? anonymousDiscover(doc) : doc
  }

  /** Signed identity answer for a caller nonce (see lib/identity.js). */
  buildIdentity (nonce, ctx = {}) {
    return createIdentityAnswer({ wif: this._config.wif, pubkeyHex: this._config.pubkeyHex, endpoint: this._endpoint, endpoints: this._endpoints, nonce, host: ctx.host || null })
  }

  /**
   * Handle a request that came through the restricted mesh listener: anonymous, same error handling
   * as the main server.
   */
  handleRestricted (req, res) {
    return this._originCtx.run({ restricted: true }, () => this._handleRequest(req, res, { anonymous: true })).catch(err => {
      // Fail loud: the caller gets a bare 500, the operator gets the reason (message only, never the request).
      this._errorLog(`[status-server] restricted request failed: ${req.method} ${String(req.url || '').split('?')[0]} - ${err && err.message ? err.message : err}`)
      if (!res.headersSent) {
        const status = err.status || 500
        res.writeHead(status)
        res.end(status === 413 ? 'Payload Too Large' : 'Internal Server Error')
      }
    })
  }

  /** chain section when there is no BSV P2P client: the tracker's validated tip. */
  _chainFromTracker () {
    const tip = this._chainTracker ? this._chainTracker.tip : null
    const src = this._headerSource && this._headerSource.lastAdvanceAt
    return { height: tip ? tip.height : null, hash: tip ? tip.hash : null, lastBlockAt: src || null }
  }

  _headerSourceStatus () {
    try { if (this._headerSource) return this._headerSource.status() } catch {}
    return { source: 'none', stale: true, ageSeconds: null }
  }

  /** The small /health document. */
  async buildHealth () {
    const status = await this.getStatus()
    return {
      status: 'ok',
      headerHeight: status.headers.bestHeight,
      connectedPeers: status.bsvNode.peers,
      synced: status.headers.bestHeight > 0
    }
  }

  /** Authentication methods this bridge accepts, for /status. */
  _authList () {
    const list = []
    if (!(this._config.auth && this._config.auth.sharedSecret === false)) list.push('secret')
    if (this._brc104) list.push('brc104')
    return list
  }

  /** Payment schemes this bridge accepts, for /status. */
  _paymentList () {
    const list = []
    if (this._paymentGate) list.push('x402')
    if (this._payGate) {
      const { brc121, brc105 } = paymentSchemes(this._config)
      if (brc121) list.push('brc121')
      if (brc105) list.push('brc105')
    }
    return list
  }

  /**
   * Record how a paid BRC request ended (served, or failed after payment) on its receive record,
   * so the operator can settle a complaint by hand.
   */
  _trackPaidOutcome (res, brc) {
    const store = this._store
    const end = res.end.bind(res)
    res.end = (...args) => {
      const r = end(...args)
      const status = res.statusCode
      store.updateReceiveRecord(brc.txid, brc.vout, {
        outcome: status >= 200 && status < 400 ? 'served' : 'failed-after-payment',
        httpStatus: status
      }).catch(err => {
        console.error(`[payments] could not record the outcome of ${brc.txid}:`, err && err.message)
      })
      return r
    }
  }

  /**
   * Check if a request is authenticated via statusSecret.
   * @param {import('node:http').IncomingMessage} req
   * @returns {boolean}
   */
  _checkAuth (req) {
    const secret = this._config.statusSecret
    if (!secret) return false
    if (this._config.auth && this._config.auth.sharedSecret === false) return false

    // Check ?auth= query param
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`)
    const authParam = url.searchParams.get('auth')
    if (authParam !== null && safeEqual(authParam, secret)) return true

    // Check Authorization: Bearer header
    const authHeader = req.headers.authorization
    if (authHeader && authHeader.startsWith('Bearer ') && safeEqual(authHeader.slice(7), secret)) return true

    return false
  }

  /**
   * Add a log entry to the ring buffer and notify SSE listeners.
   * @param {string} message
   */
  /**
   * Answer a /spv request from a legacy proof object. With no ?format query (or with
   * config.spv.formats === false) the answer is exactly the legacy JSON. Otherwise the
   * legacy fields stay and bump / beef / atomicBeef are added (BRC-74, BRC-62, BRC-95).
   */
  async _spvRespond (req, res, url, result, jsonHeaders) {
    const format = url.searchParams.get('format')
    const formatsOn = !(this._config.spv && this._config.spv.formats === false)
    if (!formatsOn || format === null) {
      res.writeHead(200, jsonHeaders)
      res.end(JSON.stringify(result))
      return
    }
    const fail = (status, error) => { res.writeHead(status, jsonHeaders); res.end(JSON.stringify({ error })) }
    if (!['bump', 'beef', 'atomic-beef'].includes(format)) return fail(400, 'unknown format; use bump, beef or atomic-beef')

    let mp
    try {
      mp = proofToMerklePath(result.txid, result.height, result.proof)
      const computed = mp.computeRoot(result.txid)
      if (result.merkleRoot && computed !== result.merkleRoot) return fail(502, 'proof does not match the block merkle root')
    } catch {
      return fail(502, 'proof could not be converted')
    }

    // Root check against the bridge's own validated header, when it has one for that height.
    let rootChecked = null
    if (this._chainTracker) {
      const h = await this._chainTracker.headerAt(result.height).catch(() => null)
      if (h) {
        if (h.merkleRoot !== mp.computeRoot(result.txid)) return fail(502, 'proof does not match local header')
        rootChecked = true
      }
    }

    const out = { ...result, bump: mp.toHex(), rootChecked }
    let bytes = null
    if (format === 'bump') {
      bytes = Buffer.from(mp.toBinary())
    } else {
      let raw
      try {
        raw = await fetchRawForBeef(result.txid, {
          store: this._store,
          txRelay: this._txRelay,
          maxBytes: (this._config.spv && this._config.spv.maxBeefTxBytes) || 1048576,
          fetchHex: (id) => this._wocRawHex(id)
        })
      } catch (e) {
        return fail(e.code === 'TOO_LARGE' ? 413 : 502, e.message)
      }
      if (!raw) return fail(502, 'raw transaction unavailable')
      if (format === 'beef') { out.beef = beefHex(raw, mp); bytes = beefBytes(raw, mp) } else { bytes = atomicBeefBytes(raw, mp); out.atomicBeef = bytes.toString('hex') }
    }

    if ((req.headers.accept || '').includes('application/octet-stream')) {
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Access-Control-Allow-Origin': '*',
        'X-Block-Height': String(result.height),
        'X-Root-Checked': String(rootChecked)
      })
      res.end(bytes)
      return
    }
    res.writeHead(200, jsonHeaders)
    res.end(JSON.stringify(out))
  }

  /** Cache an SPV proof result; capped at 10,000 entries, oldest out (the store-hit path had no cap). */
  _cacheSpv (txid, result) {
    if (!this._spvCache.has(txid) && this._spvCache.size >= 10000) this._spvCache.delete(this._spvCache.keys().next().value)
    this._spvCache.set(txid, result)
  }

  addLog (message) {
    const entry = { timestamp: Date.now(), message }
    this._logs.push(entry)
    if (this._logs.length > this._maxLogs) {
      this._logs.shift()
    }
    // Notify SSE listeners
    for (const listener of this._logListeners) {
      listener(entry)
    }
  }

  /**
   * Create a job for tracking async actions.
   * @returns {{ jobId: string, log: function }}
   */
  _createJob () {
    const jobId = `job_${++this._jobCounter}_${Date.now()}`
    const job = { status: 'running', events: [], done: false, listeners: new Set() }
    this._jobs.set(jobId, job)

    // Auto-cleanup after 5 minutes
    const cleanup = setTimeout(() => this._jobs.delete(jobId), 5 * 60 * 1000)
    if (cleanup.unref) cleanup.unref()

    const log = (type, message, data) => {
      const event = { type, message, data, timestamp: Date.now() }
      job.events.push(event)
      if (type === 'done' || type === 'error') {
        job.status = type === 'error' ? 'failed' : 'completed'
        job.done = true
      }
      // Notify SSE listeners
      for (const listener of job.listeners) {
        listener(event)
      }
    }

    return { jobId, log }
  }

  /**
   * Read the full JSON body from a request.
   * @param {import('node:http').IncomingMessage} req
   * @returns {Promise<object>}
   */
  // Bounded body read (1 MiB default; broadcast routes pass STATUS_BROADCAST_MAX_BYTES, raw tx hex). Over the cap -> 413.
  _readBody (req, maxBytes = 1_048_576) {
    if (req._rawBody !== undefined) {
      // The payment gate already read this body (grace window); parse it as _readBody would.
      return new Promise((resolve, reject) => {
        if (req._rawBody.length > maxBytes) return reject(Object.assign(new Error('Request body too large'), { status: 413, statusCode: 413 }))
        const body = req._rawBody.toString('utf8')
        try { resolve(body ? JSON.parse(body) : {}) } catch (e) { reject(e) }
      })
    }
    return new Promise((resolve, reject) => {
      const chunks = []
      let size = 0
      let done = false
      const settle = (fn, arg) => { if (done) return; done = true; fn(arg) }
      req.on('data', chunk => {
        if (done) return
        size += chunk.length
        if (size > maxBytes) {
          try { req.destroy() } catch { /* already gone */ }
          settle(reject, Object.assign(new Error('Request body too large'), { status: 413, statusCode: 413 }))
          return
        }
        chunks.push(chunk)
      })
      req.on('end', () => {
        // Buffer accumulation + single decode — avoids mis-decoding a multi-byte UTF-8 char
        // split across chunks (the string-concat path could).
        try { const body = Buffer.concat(chunks).toString('utf8'); settle(resolve, body ? JSON.parse(body) : {}) } catch (e) { settle(reject, e) }
      })
      req.on('error', (e) => settle(reject, e))
      // settle-once guard + reject on a premature close, so a dropped connection can't leave
      // this Promise (and its request handler) hanging forever.
      req.on('close', () => settle(reject, new Error('connection closed before body completed')))
    })
  }

  // Tiny per-IP sliding-window limiter for abuse-prone open routes (broadcast relay). Bounded:
  // prunes each IP's window on access, and caps the tracked-IP map.
  _rateLimit (req, bucket, max, windowMs) {
    if (!this._rateBuckets) this._rateBuckets = new Map()
    let m = this._rateBuckets.get(bucket)
    if (!m) { m = new Map(); this._rateBuckets.set(bucket, m) }
    const ip = req.socket && req.socket.remoteAddress
    if (!ip) return false // no identifiable source IP → fail closed, don't collapse into one shared bucket
    const now = Date.now()
    const floor = now - windowMs
    const hits = (m.get(ip) || []).filter(t => t > floor)
    if (hits.length >= max) { m.set(ip, hits); return false }
    hits.push(now)
    m.set(ip, hits)
    if (m.size > 5000) { for (const [k, v] of m) { if (!v.length || v[v.length - 1] <= floor) m.delete(k) } }
    return true
  }

  // Shared broadcast-body gate (jury refinement): ONE size-cap + rate-limit path for BOTH
  // /broadcast and /api/broadcast, so the two routes can't drift. Returns the parsed body, or
  // null after having already sent a 429 / 413 response (caller must return on null).
  async _readBroadcastBody (req, res, exempt = false) {
    // The per-IP limit is for anonymous callers; the operator and a paying caller are not throttled by it (behind an onion
    // service every caller shares one source address, so a shared per-IP bucket would throttle everyone together).
    if (!exempt && !this._rateLimit(req, 'broadcast', BROADCAST_RATE_MAX, BROADCAST_RATE_WINDOW_MS)) {
      res.writeHead(429, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: 'rate limit exceeded' }))
      return null
    }
    try {
      return await this._readBody(req, STATUS_BROADCAST_MAX_BYTES)
    } catch (e) {
      const code = e && (e.statusCode === 413 || e.status === 413) ? 413 : 400
      res.writeHead(code, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: code === 413 ? 'request body too large' : 'invalid request body' }))
      return null
    }
  }

  /**
   * Check SSL certificate for a hostname.
   */
  _checkSSL (hostname) {
    return new Promise((resolve) => {
      const req = https.request({ hostname, port: 443, method: 'HEAD', rejectUnauthorized: false, timeout: 5000 }, (res) => {
        const cert = res.socket.getPeerCertificate()
        if (!cert || !cert.valid_to) { resolve(null); req.destroy(); return }
        resolve({
          valid: res.socket.authorized,
          issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown',
          expiresAt: new Date(cert.valid_to).toISOString(),
          daysRemaining: Math.floor((new Date(cert.valid_to) - Date.now()) / 86400000)
        })
        req.destroy()
      })
      req.on('error', () => resolve(null))
      req.setTimeout(5000, () => { req.destroy(); resolve(null) })
      req.end()
    })
  }

  /**
   * Health-check a single app.
   */
  async _checkApp (app) {
    const entry = this._appChecks.get(app.url)
    if (!entry) return
    const start = Date.now()
    let statusCode = 0
    let up = false
    let errorMsg = null
    try {
      const controller = new AbortController()
      const timeout = setTimeout(() => controller.abort(), 5000)
      const res = await this._fetchProvider(app.healthUrl || app.url, { method: app.healthUrl ? 'GET' : 'HEAD', signal: controller.signal, redirect: 'follow' })
      clearTimeout(timeout)
      statusCode = res.status
      up = statusCode >= 200 && statusCode < 400
    } catch (err) {
      errorMsg = err.message || 'Request failed'
    }
    const check = { timestamp: new Date().toISOString(), up, statusCode, responseTimeMs: Date.now() - start }
    entry.checks.push(check)
    if (entry.checks.length > 100) entry.checks.shift()
    if (!up) entry.lastError = { message: errorMsg || `HTTP ${statusCode}`, timestamp: check.timestamp }
  }

  /**
   * Run health checks on all configured apps.
   */
  async _checkAllApps () {
    if (!this._config.apps) return
    for (const app of this._config.apps) {
      await this._checkApp(app)
    }
  }

  /**
   * Start background app health monitoring (30s interval).
   */
  startAppMonitoring () {
    if (!this._config.apps || this._config.apps.length === 0) return
    this._checkAllApps()
    this._appCheckInterval = setInterval(() => this._checkAllApps(), 30000)
  }

  /**
   * Stop background app health monitoring.
   */
  stopAppMonitoring () {
    if (this._appCheckInterval) {
      clearInterval(this._appCheckInterval)
      this._appCheckInterval = null
    }
  }

  /**
   * Start background tx cleanup — deletes confirmed txs from PersistentStore.
   * Runs every 5 minutes. Checks ARC for confirmation status.
   */
  startTxCleanup () {
    if (!this._store) return
    const CLEANUP_INTERVAL = 5 * 60 * 1000 // 5 minutes
    const BATCH_SIZE = 50 // check 50 txs per cycle to avoid hammering ARC

    const cleanup = async () => {
      // g-Gamma-flap-fix: bail before starting if shutdown began
      if (this._isShuttingDown) return

      // Pass 1: Delete confirmed raw tx hex (existing behavior)
      try {
        let checked = 0
        let deleted = 0
        for await (const txid of this._store.listTxIds()) {
          if (this._isShuttingDown) break  // ← break the iterator on shutdown
          if (checked >= BATCH_SIZE) break
          checked++
          try {
            const arcBase = getUpstream().arcBaseUrl
            if (!arcBase) break // no ARC configured (regtest): nothing to ask
            const arcRes = await this._fetchProvider(`${arcBase}/v1/tx/${txid}`, {
              signal: AbortSignal.timeout(5000)
            })
            if (arcRes.ok) {
              const data = await arcRes.json().catch(() => null)
              // ARC returns txStatus: 'SEEN_ON_NETWORK' or 'MINED' etc.
              if (data && (data.txStatus === 'MINED' || data.blockHeight > 0)) {
                if (this._isShuttingDown) break  // last-second guard before db write
                await this._store.deleteTx(txid)
                deleted++
              }
            }
          } catch {} // skip this tx on error, try next cycle
        }
        if (deleted > 0) {
          console.log(`[tx-cleanup] Deleted ${deleted}/${checked} confirmed txs from PersistentStore`)
        }
      } catch (e) {
        // Suppress iterator/db errors that happen during shutdown — they're expected
        if (!this._isShuttingDown) console.error('[tx-cleanup] Error:', e.message)
      }

      if (this._isShuttingDown) return

      // Pass 2: Prune ghost UTXOs — unconfirmed UTXO txids that never got mined
      try {
        const utxoTxIds = await this._store.listUnspentUtxoTxIds()
        let ghostsDeleted = 0
        let utxosChecked = 0

        for (const txid of utxoTxIds) {
          if (this._isShuttingDown) break
          if (utxosChecked >= BATCH_SIZE) break
          utxosChecked++
          try {
            const arcBase = getUpstream().arcBaseUrl
            if (!arcBase) break // no ARC configured (regtest): nothing to ask
            const arcRes = await this._fetchProvider(`${arcBase}/v1/tx/${txid}`, {
              signal: AbortSignal.timeout(5000)
            })
            if (arcRes.ok) {
              const data = await arcRes.json().catch(() => null)
              if (data && (data.txStatus === 'MINED' || data.blockHeight > 0)) {
                continue // confirmed — keep this UTXO
              }
            }
            // Not mined — delete all UTXOs from this txid
            if (this._isShuttingDown) break
            const utxos = await this._store.getUnspentByTxId(txid)
            for (const u of utxos) {
              if (this._isShuttingDown) break
              await this._store.deleteUtxo(u.txid, u.vout)
              ghostsDeleted++
            }
          } catch {} // skip on error, try next cycle
        }
        if (ghostsDeleted > 0) {
          console.log(`[utxo-cleanup] Pruned ${ghostsDeleted} ghost UTXOs from ${utxosChecked} unconfirmed txids`)
        }
      } catch (e) {
        if (!this._isShuttingDown) console.error('[utxo-cleanup] Error:', e.message)
      }
    }

    // First run after 60s (let bridge stabilize), then every 5 minutes
    this._txCleanupInitTimer = setTimeout(() => {
      this._txCleanupInitTimer = null
      this._activeCleanup = cleanup()
      this._txCleanupInterval = setInterval(() => {
        // Track the latest run so stop() can await it
        this._activeCleanup = cleanup()
      }, CLEANUP_INTERVAL)
    }, 60000)
  }

  /**
   * Stop background tx cleanup. Now async — waits for any in-flight cleanup
   * to break out of its loop before returning, so the caller can safely close
   * the underlying database without orphaning iterators.
   */
  async stopTxCleanup () {
    this._isShuttingDown = true
    if (this._txCleanupInitTimer) {
      clearTimeout(this._txCleanupInitTimer)
      this._txCleanupInitTimer = null
    }
    if (this._txCleanupInterval) {
      clearInterval(this._txCleanupInterval)
      this._txCleanupInterval = null
    }
    if (this._activeCleanup) {
      try { await this._activeCleanup } catch {} // swallow any iterator-after-close
      this._activeCleanup = null
    }
  }

  /**
   * Start the HTTP server on localhost.
   * @returns {Promise<void>}
   */
  start () {
    return new Promise((resolve, reject) => {
      // BEEF in a header can pass Node's default 16 KiB header limit; raised only when a BRC scheme is on.
      const serverOpts = {}
      if (this._payGate) {
        const mh = this._config.payments && this._config.payments.maxHeaderBytes
        serverOpts.maxHeaderSize = Number.isSafeInteger(mh) && mh > 0 ? mh : 81920
      }
      // maxHeaderSize is a creation-time option of Node's HTTP server and cannot change on a live
      // server, so a PATCH /x402 that turns charging on later does not raise it: BEEF headers over
      // 16 KiB then fail until the next restart (documented in the operator handbook).
      if (this._store && !this._claimSweepTimer) {
        this._claimSweepTimer = setInterval(() => this._pruneClaims(), 3600000)
        if (this._claimSweepTimer.unref) this._claimSweepTimer.unref()
      }
      this._server = createServer(serverOpts, (req, res) => {
        // CORS headers for federation dashboard
        res.setHeader('Access-Control-Allow-Origin', '*')
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS')
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, XDeployment-ID, X-CallbackUrl, X-CallbackToken, X-WaitFor, X-Topics, x-402-proof, x-bsv-beef, x-bsv-sender, x-bsv-nonce, x-bsv-time, x-bsv-vout, x-bsv-payment, x-bsv-auth-version, x-bsv-auth-identity-key, x-bsv-auth-nonce, x-bsv-auth-your-nonce, x-bsv-auth-signature, x-bsv-auth-request-id')
        res.setHeader('Access-Control-Expose-Headers', 'x-bsv-sats, x-bsv-server, x-bsv-payment-version, x-bsv-payment-satoshis-required, x-bsv-payment-derivation-prefix, x-bsv-auth-identity-key, x-bsv-auth-version, x-bsv-auth-nonce, x-bsv-auth-your-nonce, x-bsv-auth-signature, x-bsv-auth-request-id, x-bsv-payment-satoshis-paid, X-Block-Height, X-Root-Checked, x-bsv-payment-error')
        res.setHeader('X-Content-Type-Options', 'nosniff')
        res.setHeader('X-Frame-Options', 'DENY')
        res.setHeader('X-XSS-Protection', '1; mode=block')

        if (req.method === 'OPTIONS') {
          res.writeHead(204)
          res.end()
          return
        }

        this._handleRequest(req, res).catch(err => {
          console.error('[status-server] Request failed:', req.url, err?.message || err)
          if (!res.headersSent) {
            const status = err.status || 500
            res.writeHead(status)
            res.end(status === 413 ? 'Payload Too Large' : 'Internal Server Error')
          }
        })
      })

      // Personal mode (g-192): config.statusBindAddress can restrict the status
      // server to localhost (127.0.0.1) so a personal/home bridge doesn't expose
      // its dashboard to the network. Defaults to 0.0.0.0 (federation default).
      const bindAddr = this._bindAddress || this._config.statusBindAddress || '0.0.0.0'
      this._server.listen(this._port, bindAddr, () => {
        this.startTxCleanup()
        if (this._meshSummary) this._meshSummary.start()
        resolve()
      })
      this._server.on('error', reject)
    })
  }

  /**
   * Route incoming HTTP requests.
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   */
  async _handleRequest (req, res, ctx = {}) {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`)
    // The payment gate normalises paths (// and a trailing /); the handlers match exact paths. Normalise
    // once, here, so a request is never charged for a path no handler serves (POST /v1/tx/ used to be paid and then 404).
    // The same function the gate uses (collapse //, strip a trailing /, decode percent-encoded segments),
    // so a path is priced exactly when a handler serves it: POST /v1/t%78 is served as /v1/tx, never charged then 404.
    const path = normalizePath(url.pathname)
    // BRC-104: the handshake endpoint, and any request signed with an identity key
    // Not on the restricted (anonymous) listener: a signed request there would re-enter without the anonymous context.
    if (this._brc104 && !req._brc104Inner && !ctx.anonymous) {
      if (req.method === 'POST' && path === '/.well-known/auth') { await this._brc104Handshake(req, res); return }
      if (req.headers['x-bsv-auth-request-id'] !== undefined || req.headers['x-bsv-auth-signature'] !== undefined) { await this._brc104Signed(req, res, url, path); return }
    }

    // The status secret, or a verified identity whose role covers this route, or a stream token.
    // ctx.anonymous: the request came through the restricted listener; the status secret and identities are ignored.
    let authenticated = ctx.anonymous ? false : this._checkAuth(req)
    if (!ctx.anonymous && !authenticated && req._identityKey && this._authPolicy.allows(req._identityKey, req.method, path)) authenticated = true
    if (!ctx.anonymous && !authenticated && req.method === 'GET' && isStreamPath(path)) {
      const tok = url.searchParams.get('token')
      if (tok && this._authPolicy.consumeStreamToken(tok, path)) authenticated = true
    }

    // POST /auth/stream-token — a verified identity asks for a one-use token to open a stream route
    if (req.method === 'POST' && path === '/auth/stream-token') {
      const json = (status, o) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)) }
      if (!req._identityKey) return json(401, { error: 'BRC-104 authentication required' })
      let body
      try { body = await this._readBody(req, 4096) } catch { return json(400, { error: 'invalid_json' }) }
      const t = typeof body.path === 'string' ? this._authPolicy.issueStreamToken(req._identityKey, body.path) : null
      if (!t) return json(403, { error: 'not allowed for this identity or not a stream route' })
      return json(200, t)
    }

    // Track requests from known app domains
    const origin = req.headers.origin || req.headers.referer || ''
    const host = (req.headers.host || '').split(':')[0]
    let trackDomain = null
    if (origin) { try { trackDomain = new URL(origin).hostname } catch {} }
    if (!trackDomain && host && this._appBridgeDomains.has(host)) trackDomain = host
    if (trackDomain && this._appBridgeDomains.has(trackDomain)) {
      let bridgeDomain = trackDomain
      if (this._config.apps) {
        for (const app of this._config.apps) {
          try { if (trackDomain === new URL(app.url).hostname) { bridgeDomain = app.bridgeDomain; break } } catch {}
        }
      }
      const data = this._requestTracker.get(bridgeDomain)
      if (data) {
        data.total++
        let ep = path
        if (path.startsWith('/tx/')) ep = '/tx/:txid'
        else if (path.startsWith('/inscription/')) ep = '/inscription/:content'
        else if (path.startsWith('/jobs/')) ep = '/jobs/:id'
        data.endpoints[ep] = (data.endpoints[ep] || 0) + 1
        data.lastSeen = new Date().toISOString()
      }
    }

    // GET /identity?nonce=<hex> — the bridge key, its endpoints and the nonce, signed by the bridge key
    if (req.method === 'GET' && path === '/identity') {
      try {
        const answer = JSON.stringify(this.buildIdentity(url.searchParams.get('nonce') || '', { host: req.headers.host || null }))
        res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(answer)
      } catch (e) {
        res.writeHead(e.status || 500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: e.status === 400 ? e.message : 'internal error' }))
      }
      return
    }

    // GET /broadcast/price — what one broadcast costs (x402 price table), free to ask
    if (req.method === 'GET' && path === '/broadcast/price') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
      res.end(JSON.stringify(buildBroadcastPrice(this._config)))
      return
    }

    // GET /.well-known/x402 — pricing discovery (always free)
    if (req.method === 'GET' && path === '/.well-known/x402') {
      handleWellKnownX402(this._config, PKG_VERSION, res)
      return
    }

    // Chain tracker routes (public data, free; config.chainTracker.enabled = false turns them off)
    if (this._chainEndpoints && await this._chainEndpoints.handle(req, res, path)) return

    // x402 payment gate — authenticated (operator) requests bypass
    const gate = this._payGate || this._paymentGate
    if (gate && !authenticated) {
      if (this._payGate && req.method === 'POST' && !(await this._peekUserTxid(req, path, res))) return
      const result = await this._originCtx.run({ restricted: !!ctx.anonymous }, () => gate(req.method, path, req))
      if (!result.ok) {
        if (result.empty) {
          res.writeHead(result.status, { ...(result.headers || {}), 'Content-Length': '0' })
          res.end()
        } else {
          res.writeHead(result.status, { 'Content-Type': 'application/json', ...(result.headers || {}) })
          res.end(JSON.stringify(result.body))
        }
        return
      }
      if (result.receipt) req._x402Receipt = result.receipt
      else if (result.grace) req._x402Receipt = { grace: true, txid: req._userTxid }
      if (result.headers) for (const [k, v] of Object.entries(result.headers)) res.setHeader(k, v)
      if (result.brc) { req._paidBrc = result.brc; this._trackPaidOutcome(res, result.brc) }
    }

    // GET /status — public or operator status
    if (req.method === 'GET' && path === '/status') {
      const status = await this.getStatus({ authenticated, anonymous: !!ctx.anonymous })
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(status))
      return
    }

    // GET /mempool — public decoded mempool transactions
    if (req.method === 'GET' && path === '/mempool') {
      const txs = []
      if (this._txRelay) {
        for (const [txid, rawHex] of this._txRelay.mempool) {
          try {
            const parsed = parseTx(rawHex)
            txs.push({
              txid,
              size: rawHex.length / 2,
              inputs: parsed.inputs,
              outputs: parsed.outputs.map(o => ({
                vout: o.vout,
                satoshis: o.satoshis,
                isP2PKH: o.isP2PKH,
                hash160: o.hash160,
                type: o.type,
                data: o.data ? o.data.map(d => d.length > 128 ? d.slice(0, 128) + '...' : d) : o.data,
                protocol: o.protocol,
                parsed: o.parsed
              }))
            })
          } catch {
            txs.push({ txid, size: rawHex.length / 2, inputs: [], outputs: [], error: 'decode failed' })
          }
        }
      }
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ count: txs.length, txs }))
      return
    }

    // GET /mempool/known/:txid — fast check if txid was seen on the BSV network
    const knownMatch = path.match(/^\/mempool\/known\/([0-9a-f]{64})$/)
    if (req.method === 'GET' && knownMatch) {
      const txid = knownMatch[1]
      if (this._txRelay && this._txRelay.mempool.has(txid)) {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ known: true, source: 'mempool' }))
      } else if (this._txRelay && this._txRelay.knownTxids.has(txid)) {
        const firstSeen = this._txRelay.knownTxids.get(txid)
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ known: true, source: 'inv', firstSeen }))
      } else {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ known: false }))
      }
      return
    }

    // GET /discover — public list of all known bridges in the mesh
    if (req.method === 'GET' && path === '/discover') {
      // Detect protocol from reverse proxy headers (Caddy, nginx) or default to http
      const proto = req.headers['x-forwarded-proto'] || (req.socket.encrypted ? 'https' : 'http')
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
      res.end(JSON.stringify(this.buildDiscover({ host: req.headers.host, proto, authenticated, anonymous: !!ctx.anonymous })))
      return
    }

    // GET /reachability — the signed reachability manifest tokens this node has published. Public: tokens
    // are public and clients verify each against their pinned issuer key (an untrusted transport can hide a
    // token, never forge one). This is the loadTokens source the app readers fetch (over loopback/onion).
    if (req.method === 'GET' && path === '/reachability') {
      const { readPublishedTokens, registryMarkerScriptHash } =
        await import('@relay-federation/registry/lib/reachability.js')
      const tokens = this._store ? await readPublishedTokens(this._store) : []
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
      res.end(JSON.stringify({ tokens, markerScriptHash: registryMarkerScriptHash() }))
      return
    }

    // GET /topology — OUR mesh view + quick reconnect pointers. Each peer carries what a
    // node needs to prioritize reconnects: negotiated protocol version, score, last-seen, live
    // state. Drives the dashboard topology and is shared peer-to-peer via PEX (v1.1).
    if (req.method === 'GET' && path === '/topology') {
      const peers = []
      if (this._peerManager) {
        for (const [pubkeyHex, conn] of this._peerManager.peers) {
          peers.push({
            pubkeyHex,
            endpoint: conn.endpoint || null,
            protocolVersion: conn.protocolVersion || null,
            connected: !!(conn.connected || conn.readyState === 1),
            score: this._scorer ? Math.round(this._scorer.getScore(pubkeyHex) * 100) / 100 : null,
            lastSeen: this._peerHealth ? this._peerHealth.getLastSeen(pubkeyHex) : null
          })
        }
      }
      // Quick reconnect pointers: best peers first (highest score, then most recently seen).
      const reconnectPointers = peers
        .filter(p => p.endpoint)
        .sort((a, b) => (b.score ?? 0) - (a.score ?? 0) || (b.lastSeen ?? 0) - (a.lastSeen ?? 0))
        .slice(0, 16)
        .map(p => ({ pubkeyHex: p.pubkeyHex, endpoint: p.endpoint, score: p.score, lastSeen: p.lastSeen, protocolVersion: p.protocolVersion }))
      const t = this._teranodeClient ? this._teranodeClient.getStatus() : null
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
      res.end(JSON.stringify({
        self: { pubkeyHex: this._config.pubkeyHex || null, endpoint: this._endpoint, name: this._config.name || null },
        peerCount: peers.length,
        peers,
        reconnectPointers,
        teranode: t ? {
          connected: t.connected, peers: t.peers, bootstrapPeers: t.bootstrapPeers, minPeers: t.minPeers, reconnects: t.reconnects, recentMiners: t.recentMiners,
          // discovery made visible: unique peers, target, dnsaddr state, connected peers with provider labels, last dial error per address
          targetPeers: t.targetPeers, discoveredPeers: t.discoveredPeers, peerEvents: t.peerEvents, peerstoreSize: t.peerstoreSize,
          dnsaddr: t.dnsaddr ? { records: t.dnsaddr.records, lastResolvedAt: t.dnsaddr.lastResolvedAt, lastError: t.dnsaddr.lastError } : null,
          connectedPeers: t.connectedPeers || [], lastDialErrors: t.lastDialErrors || []
        } : null
      }))
      return
    }

    // GET /mesh/summary — cached summary of every known bridge (one request instead of one proxied call per bridge).
    // Not on the restricted listener's allowlist; if it is ever mounted there, the answer is the anonymous allowlist view.
    if (req.method === 'GET' && path === '/mesh/summary') {
      if (!authenticated && !this._rateLimit(req, 'summary', 120, 60_000)) {
        res.writeHead(429, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'rate limited' }))
        return
      }
      const wasIdle = (Date.now() - this._summaryAskedAt) >= 10 * 60 * 1000
      this._summaryAskedAt = Date.now()
      if (wasIdle && this._meshSummary) this._meshSummary.refresh().catch(() => {}) // wake the refresher; this answer is the last-known cache
      const doc = await this.buildMeshSummary({ authenticated, anonymous: !!ctx.anonymous })
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
      res.end(JSON.stringify(doc))
      return
    }

    // GET /mesh/proxy?url=... — proxy requests to other bridges (avoids mixed-content when dashboard is HTTPS)
    if (req.method === 'GET' && path === '/mesh/proxy') {
      // Unauthenticated public proxy — rate-limit per IP so a flood of concurrent requests
      // (each buffering up to the response cap) can't pressure memory.
      if (!authenticated && !this._rateLimit(req, 'proxy', 240, 60_000)) {
        res.writeHead(429, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ error: 'rate limited' }))
        return
      }
      const targetUrl = url.searchParams.get('url')
      if (!targetUrl) {
        res.writeHead(400, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ error: 'Missing url parameter' }))
        return
      }
      let t
      try { t = new URL(targetUrl) } catch {
        res.writeHead(400, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ error: 'Invalid URL' }))
        return
      }
      // scheme allowlist: block file://, gopher:// and the rest
      if (t.protocol !== 'http:' && t.protocol !== 'https:') {
        res.writeHead(403, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ error: 'Scheme not allowed' }))
        return
      }
      // Only allow proxying to read-only mesh endpoints (path allowlist)
      const allowedPrefixes = ['/status', '/mempool', '/discover', '/tx/', '/address/', '/inscriptions', '/tokens', '/token/', '/apps', '/x402', '/proof/', '/api/crawler/', '/health']
      if (!allowedPrefixes.some(p => t.pathname === p || t.pathname.startsWith(p))) {
        res.writeHead(403, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ error: 'Path not allowed through proxy' }))
        return
      }
      const prep = await this._prepareProxyTarget(t, targetUrl, authenticated)
      if (prep.deny) {
        res.writeHead(prep.deny.status, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ error: prep.deny.error }))
        return
      }
      try {
        const proxyRes = await this._proxyFetch(prep)
        if (proxyRes.tooLarge) {
          res.writeHead(502, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
          res.end(JSON.stringify({ error: 'upstream response too large' }))
          return
        }
        const payload = proxyRes.buf
        // nosniff so a reflected upstream content-type cannot be sniffed into something executable.
        res.writeHead(proxyRes.status, { 'Content-Type': proxyRes.headers.get('content-type') || 'application/json', 'X-Content-Type-Options': 'nosniff', 'Access-Control-Allow-Origin': '*' })
        res.end(payload)
      } catch (err) {
        res.writeHead(502, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ error: 'Proxy fetch failed', message: err.message }))
      }
      return
    }

    // GET / or /dashboard — built-in HTML dashboard
    if (req.method === 'GET' && (path === '/' || path === '/dashboard')) {
      res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Security-Policy': DASHBOARD_CSP })
      res.end(DASHBOARD_HTML)
      return
    }

    // GET /art/:filename — static art assets for Forest tab
    if (req.method === 'GET' && path.startsWith('/art/')) {
      const filename = path.slice(5)
      if (filename.includes('..') || filename.includes('/')) {
        res.writeHead(400)
        res.end('Bad request')
        return
      }
      const ext = filename.split('.').pop()
      const types = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg' }
      try {
        const data = readFileSync(join(__dirname, '..', 'dashboard', 'art', filename))
        res.writeHead(200, { 'Content-Type': types[ext] || 'application/octet-stream', 'Cache-Control': 'public, max-age=86400' })
        res.end(data)
      } catch {
        res.writeHead(404)
        res.end('Not found')
      }
      return
    }

    // ARC-shaped broadcast routes (after the x402 gate, so a priced /v1/tx is paid through it)
    if (this._arcEndpoints && await this._arcEndpoints.handle(req, res, path, { authenticated })) return

    // POST /broadcast — relay a raw tx to peers (uses same waterfall as /api/broadcast)
    if (req.method === 'POST' && path === '/broadcast') {
      if (!authenticated && !req._x402Receipt) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized. Provide statusSecret or a valid x402 payment receipt.' }))
        return
      }
      const body = await this._readBroadcastBody(req, res, authenticated || !!req._x402Receipt)
      if (body === null) return
      const { rawHex } = body
      if (!rawHex || typeof rawHex !== 'string') {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'rawHex required' }))
        return
      }
      const buf = Buffer.from(rawHex, 'hex')
      const hash = createHash('sha256').update(createHash('sha256').update(buf).digest()).digest()
      const txid = Buffer.from(hash).reverse().toString('hex')
      // Relay → P2P → ARC → WoC → confirm gossip (lib/broadcast-core.js); a hidden-origin path gets no P2P and no clear mesh relay
      const { confirmed, source: confirmSource, relayPeers } = await runBroadcastWaterfall(
        this._broadcastCtx(), { txid, rawHex })

      if (confirmed) {
        const fed = this._txRelay ? this._txRelay.getConfirmations(txid) : { bridges: 0, totalBsvPeers: 0, confirmations: [] }
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ txid, peers: relayPeers, confirmed: true, source: confirmSource, federation: fed }))
      } else {
        res.writeHead(502, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Broadcast failed — no miner accepted the transaction', txid }))
      }
      return
    }

    // POST /data — submit a signed data envelope for relay
    if (req.method === 'POST' && path === '/data') {
      if (!this._dataRelay) {
        res.writeHead(503, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Data relay not available' }))
        return
      }
      let body
      try {
        body = await this._readBody(req)
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'invalid_json' }))
        return
      }
      handlePostData(this._dataRelay, body, res)
      return
    }

    // GET /data/topics — list topics with summary objects
    if (req.method === 'GET' && path === '/data/topics') {
      if (!this._dataRelay) {
        res.writeHead(503, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Data relay not available' }))
        return
      }
      handleGetTopics(this._dataRelay, res)
      return
    }

    // GET /data/:topic — query cached envelopes with since/limit/hasMore
    if (req.method === 'GET' && path.startsWith('/data/')) {
      if (!this._dataRelay) {
        res.writeHead(503, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Data relay not available' }))
        return
      }
      const topic = path.slice(6) // already decoded once at the top of _handleRequest
      if (!topic) {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Topic required' }))
        return
      }
      handleGetData(this._dataRelay, topic, url.searchParams, res)
      return
    }

    // GET /utxos/:address — Sable unspent outputs for an address.
    //
    // The bridge is an SPV mesh node with no full UTXO set, so it cannot enumerate an
    // arbitrary address's UTXOs from its own state. Layered like /spent:
    //   1. Local UTXO store (getUnspentByAddress) — watched addresses, most current.
    //   2. WoC /address/:addr/unspent fallback (caps at 1000 outputs).
    // Returns [{ txid, vout, satoshis, scriptHex }]; 200 [] for an address with no UTXOs.
    // WoC omits locking scripts, so scriptHex is derived as the P2PKH script of the address.
    // Entries marked scriptType (bare P2PK / multisig) or carrying a different script hash are skipped.
    const utxosMatch = path.match(/^\/utxos\/([a-zA-Z0-9]{20,80})$/)
    if (req.method === 'GET' && utxosMatch) {
      const address = utxosMatch[1]

      // 1. Local store (watched addresses).
      if (this._store) {
        try {
          const local = await this._store.getUnspentByAddress(address)
          if (Array.isArray(local) && local.length > 0) {
            res.writeHead(200, { 'Content-Type': 'application/json' })
            res.end(JSON.stringify(local.map(u => ({
              txid: u.txid, vout: u.vout, satoshis: u.satoshis, scriptHex: u.scriptHex
            }))))
            return
          }
        } catch {}
      }

      // 2. WoC fallback. Derive P2PKH scriptHex from the address (WoC unspent omits scripts).
      try {
        const resp = await this._fetchProvider(`https://api.whatsonchain.com/v1/bsv/main/address/${address}/unspent`)
        if (!resp.ok) {
          res.writeHead(502, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ error: `utxo lookup upstream ${resp.status}` }))
          return
        }
        const woc = await resp.json()
        let scriptHex = ''
        try { scriptHex = `76a914${addressToHash160(address)}88ac` } catch {}
        const out = (Array.isArray(woc) ? woc : []).filter(u => isP2pkhUtxoEntry(u, scriptHex)).map(u => ({
          txid: u.tx_hash, vout: u.tx_pos, satoshis: u.value, scriptHex
        }))
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(out))
        return
      } catch (err) {
        res.writeHead(502, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: `utxo lookup failed: ${err.message}` }))
        return
      }
    }

    // GET /spent/:txid/:vout — Sable is an outpoint currently spent?
    //
    // The bridge is an SPV mesh node and does NOT hold the full UTXO set, so it cannot
    // answer spend status for an arbitrary outpoint from its own state. The /tx endpoint
    // returns parsed raw-tx outputs, which by construction carry NO spend information.
    // This endpoint provides the missing capability with a layered check:
    //   1. Local spent-input cache (recent local broadcasts / watched-address spends) —
    //      catches the double-sell window before WoC has indexed the spend.
    //   2. WoC confirmed-spend API fallback for everything else.
    //
    // Response: { spent: boolean, spendingTxid: string|null, source: 'local'|'woc' }
    const spentMatch = path.match(/^\/spent\/([0-9a-fA-F]{64})\/(\d+)$/)
    if (req.method === 'GET' && spentMatch) {
      const stxid = spentMatch[1].toLowerCase()
      const svout = parseInt(spentMatch[2], 10)

      // 1. Local spent-input cache — a HINT, not an authority.
      //
      // This used to return immediately on a local hit, so a stale entry shadowed consensus
      // permanently: the network was never consulted for exactly the outpoints most likely to be
      // wrong. Now a local hit is CROSS-CHECKED below (mirroring the "[ghost-fix]" the /utxos path
      // already does), and only survives if consensus does not contradict it.
      //
      // Cost is bounded: a local hit exists only for outpoints this bridge broadcast a spend for.
      let localEntry = null
      if (this._store) {
        try { localEntry = await this._store.getSpentInput(stxid, svout) } catch {}
      }

      // 2. WoC confirmed-spend API. 200 = spent (+ spending txid); 404 = unspent.
      try {
        const resp = await this._fetchProvider(`https://api.whatsonchain.com/v1/bsv/main/tx/${stxid}/${svout}/spent`)
        if (resp.status === 404) {
          // Consensus says UNSPENT. A local entry claiming otherwise is a ghost — clear it, exactly
          // as the /utxos path already does ("[ghost-fix]"). Without this a stale local entry
          // shadows the truth permanently, because the local check above returns before the network
          // is ever consulted.
          if (this._store) {
            try {
              const ghost = await this._store.getSpentInput(stxid, svout)
              if (ghost) {
                console.log(`[ghost-fix] /spent clearing stale local entry ${stxid}:${svout} (network says unspent)`)
                await this._store.clearSpentInput(stxid, svout)
              }
            } catch {}
          }
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ spent: false, spendingTxid: null, source: 'woc' }))
          return
        }
        if (resp.ok) {
          const body = await resp.json()
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ spent: true, spendingTxid: body.txid || null, source: 'woc' }))
          return
        }
        // Non-200/404 from WoC — consensus is UNAVAILABLE, not "unspent".
        // Fall back to the local hint if we have one, clearly labelled as unverified so a caller
        // can decide whether that is good enough for its purpose; otherwise surface the error.
        if (localEntry) {
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ spent: true, spendingTxid: localEntry.spentByTxid || null, source: 'local-unverified' }))
          return
        }
        res.writeHead(502, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: `spend lookup upstream ${resp.status}` }))
        return
      } catch (err) {
        if (localEntry) {
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ spent: true, spendingTxid: localEntry.spentByTxid || null, source: 'local-unverified' }))
          return
        }
        res.writeHead(502, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: `spend lookup failed: ${err.message}` }))
        return
      }
    }

    // GET /tx/:txid — fetch and parse transaction with full protocol support
    // GET /tx/:txid/hex — raw transaction hex ( enabler for the run-db bridge adapter).
    // run-db must re-execute RUN jigs from raw hex; the parsed /tx/:txid handler below returns JSON.
    // Source priority mirrors /tx/:txid: mempool → P2P → WoC.
    const txHexMatch = path.match(/^\/tx\/([0-9a-f]{64})\/hex$/)
    if (req.method === 'GET' && txHexMatch) {
      const txid = txHexMatch[1]
      let rawHex = null
      if (this._txRelay && this._txRelay.mempool.has(txid)) rawHex = this._txRelay.mempool.get(txid)
      if (!rawHex && this._bsvNodeClient) {
        try { rawHex = (await this._bsvNodeClient.getTx(txid, 5000)).rawHex } catch {}
      }
      if (!rawHex) {
        try {
          const resp = await this._fetchProvider(`https://api.whatsonchain.com/v1/bsv/main/tx/${txid}/hex`)
          if (resp.ok) rawHex = await resp.text()
        } catch {}
      }
      if (!rawHex) {
        res.writeHead(404, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ error: 'tx not found' }))
        return
      }
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Access-Control-Allow-Origin': '*' })
      res.end(rawHex.trim())
      return
    }

    if (req.method === 'GET' && path.startsWith('/tx/')) {
      const txid = path.slice(4)
      if (!txid || txid.length !== 64) {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Invalid txid' }))
        return
      }

      let rawHex = null
      let source = null

      // Check mempool first
      if (this._txRelay && this._txRelay.mempool.has(txid)) {
        rawHex = this._txRelay.mempool.get(txid)
        source = 'mempool'
      }

      // Try P2P
      if (!rawHex && this._bsvNodeClient) {
        try {
          const result = await this._bsvNodeClient.getTx(txid, 5000)
          rawHex = result.rawHex
          source = 'p2p'
        } catch {}
      }

      // Fall back to WoC
      if (!rawHex) {
        try {
          const resp = await this._fetchProvider(`https://api.whatsonchain.com/v1/bsv/main/tx/${txid}/hex`)
          if (!resp.ok) throw new Error(`WoC ${resp.status}`)
          rawHex = await resp.text()
          source = 'woc'
        } catch (err) {
          res.writeHead(404, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ error: `tx not found: ${err.message}` }))
          return
        }
      }

      // Parse with full protocol support
      try {
        const parsed = parseTx(rawHex)
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({
          txid: parsed.txid,
          source,
          size: rawHex.length / 2,
          inputs: parsed.inputs,
          outputs: parsed.outputs
        }))
      } catch (err) {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ txid, source, size: rawHex.length / 2, error: 'parse failed: ' + err.message }))
      }
      return
    }

    // POST /register — operator: start async registration
    if (req.method === 'POST' && path === '/register') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized. Provide statusSecret via ?auth= or Authorization header.' }))
        return
      }
      const { runRegister } = await import('./actions.js')
      const { jobId, log } = this._createJob()
      res.writeHead(202, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ jobId, stream: `/jobs/${jobId}` }))
      // Run async — don't await
      runRegister({ config: this._config, store: this._store, log, dialPolicy: this._dialPolicy }).catch(err => {
        log('error', err.message)
      })
      return
    }

    // POST /publish-reachability — operator: publish a signed reachability manifest token on-chain (async).
    // The token is minted elsewhere with the pinned issuer key (the companion wallet reachability-mint tool); this
    // only funds/broadcasts a TKRM1 carrier + TKRMREG1 marker with the bridge's own key.
    if (req.method === 'POST' && path === '/publish-reachability') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized. Provide statusSecret via ?auth= or Authorization header.' }))
        return
      }
      const body = await this._readBody(req)
      const token = body && body.token
      if (!token || typeof token !== 'string' || !token.includes('.')) {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'token required (mint with the companion wallet reachability-mint tool)' }))
        return
      }
      const { runPublishReachability } = await import('./actions.js')
      const { jobId, log } = this._createJob()
      res.writeHead(202, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ jobId, stream: `/jobs/${jobId}` }))
      runPublishReachability({ config: this._config, store: this._store, token, log, dialPolicy: this._dialPolicy }).catch(err => {
        log('error', err.message)
      })
      return
    }

    // POST /update-endpoint — operator: replace the on-chain endpoint (async). Body (all optional):
    // { stakeTxid, endpoint, endpoints, dryRun }. dryRun builds the transaction and does not broadcast.
    if (req.method === 'POST' && path === '/update-endpoint') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized. Provide statusSecret via ?auth= or Authorization header.' }))
        return
      }
      const { runUpdateEndpoint } = await import('./actions.js')
      const body = await this._readBody(req)
      const { jobId, log } = this._createJob()
      res.writeHead(202, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ jobId, stream: `/jobs/${jobId}` }))
      runUpdateEndpoint({
        config: this._config,
        store: this._store,
        stakeTxid: body.stakeTxid || this._beaconStatus?.stakeTxid,
        endpoint: typeof body.endpoint === 'string' ? body.endpoint : undefined,
        endpoints: Array.isArray(body.endpoints) ? body.endpoints : undefined,
        broadcast: body.dryRun !== true,
        dialPolicy: this._dialPolicy,
        log
      }).catch(err => {
        log('error', err.message)
      })
      return
    }

    // POST /deregister — operator: start async deregistration
    if (req.method === 'POST' && path === '/deregister') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized. Provide statusSecret via ?auth= or Authorization header.' }))
        return
      }
      const { runDeregister } = await import('./actions.js')
      const body = await this._readBody(req)
      const { jobId, log } = this._createJob()
      res.writeHead(202, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ jobId, stream: `/jobs/${jobId}` }))
      runDeregister({ config: this._config, store: this._store, reason: body.reason || 'shutdown', log, dialPolicy: this._dialPolicy }).catch(err => {
        log('error', err.message)
      })
      return
    }

    // POST /fund — operator: store a funding tx (synchronous)
    if (req.method === 'POST' && path === '/fund') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized. Provide statusSecret via ?auth= or Authorization header.' }))
        return
      }
      const { runFund } = await import('./actions.js')
      const body = await this._readBody(req)
      if (!body.rawHex) {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'rawHex required' }))
        return
      }
      try {
        const result = await runFund({ config: this._config, store: this._store, rawHex: body.rawHex, log: () => {} })
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(result))
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: err.message }))
      }
      return
    }

    // POST /connect — operator: connect to a peer endpoint
    if (req.method === 'POST' && path === '/connect') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized. Provide statusSecret via ?auth= or Authorization header.' }))
        return
      }
      const body = await this._readBody(req)
      if (!body.endpoint) {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'endpoint required (e.g. ws://host:port)' }))
        return
      }
      if (!this._peerManager || !this._performOutboundHandshake) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Bridge not running — peer manager unavailable' }))
        return
      }
      try {
        const conn = this._peerManager.connectToPeer({ endpoint: body.endpoint })
        if (conn) {
          conn.on('open', () => this._performOutboundHandshake(conn))
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ endpoint: body.endpoint, status: 'connecting' }))
        } else {
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end(JSON.stringify({ endpoint: body.endpoint, status: 'already_connected_or_failed' }))
        }
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: err.message }))
      }
      return
    }

    // POST /send — operator: send BSV from bridge wallet
    if (req.method === 'POST' && path === '/send') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized. Provide statusSecret via ?auth= or Authorization header.' }))
        return
      }
      const { runSend } = await import('./actions.js')
      const body = await this._readBody(req)
      if (!body.toAddress || !body.amount) {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'toAddress and amount required' }))
        return
      }
      const { jobId, log } = this._createJob()
      res.writeHead(202, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ jobId, stream: `/jobs/${jobId}` }))
      runSend({ config: this._config, store: this._store, toAddress: body.toAddress, amount: Number(body.amount), log, dialPolicy: this._dialPolicy }).catch(err => {
        log('error', err.message)
      })
      return
    }

    // GET /payments — operator: coins received on derived keys (BRC-121, BRC-105) and what became of them.
    // ?export=1 returns every record in full (derivation strings and raw transactions): back it up with the
    // bridge data, because the derivation strings are the only way to compute the spending keys.
    if (req.method === 'GET' && path === '/payments') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized' }))
        return
      }
      if (!this._store) {
        res.writeHead(503, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'store not available' }))
        return
      }
      const full = url.searchParams.get('export') === '1'
      // Payer identity keys and derivation strings are for the admin role (the secret or an admin identity) only.
      const isAdmin = this._checkAuth(req) || (!!req._identityKey && this._authPolicy.allows(req._identityKey, 'POST', '/payments/sweep'))
      if (full && !isAdmin) {
        res.writeHead(403, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'export needs the admin role' }))
        return
      }
      const state = url.searchParams.get('state')
      const all = await this._store.getReceiveRecords({ states: state ? [state] : null })
      const records = full
        ? all
        : all.map(({ rawHex, sweepRawHex, derivationPrefix, derivationSuffix, senderIdentityKey, ...rest }) => (isAdmin ? { senderIdentityKey, ...rest } : rest))
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ unswept: await this._store.getUnsweptTotals(), count: records.length, records }))
      return
    }

    // POST /payments/sweep — operator: move derived-key coins to the main address (manual only, runs as a job)
    if (req.method === 'POST' && path === '/payments/sweep') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized. Provide statusSecret via ?auth= or Authorization header.' }))
        return
      }
      if (!this._store) {
        res.writeHead(503, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'store not available' }))
        return
      }
      let body
      try { body = await this._readBody(req) } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'invalid_json' }))
        return
      }
      if (this._sweepRunning) {
        res.writeHead(409, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'a sweep is already running' }))
        return
      }
      const { runSweep } = await import('./payment-sweep.js')
      const { jobId, log } = this._createJob()
      res.writeHead(202, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ jobId, stream: `/jobs/${jobId}` }))
      this._sweepRunning = true
      const broadcast = async ({ txid, rawHex, ancestors }) => {
        // The strong rule: a P2P getdata is not acceptance (see lib/broadcast-core.js strongBroadcast).
        const ctx = this._broadcastCtx()
        for (const a of ancestors || []) { try { await runBroadcastWaterfall({ txRelay: ctx.txRelay, bsvNodeClient: null }, a) } catch (e) { log('step', `Payment ${a.txid} broadcast error: ${e.message}`) } }
        return (await strongBroadcast(ctx, { txid, rawHex })).accepted
      }
      runSweep({
        config: this._config,
        store: this._store,
        broadcast,
        checkLive: networkLiveness,
        abandon: body.abandon === true,
        log,
        includeStates: Array.isArray(body.includeStates) ? body.includeStates : [],
        maxInputs: body.maxInputs
      }).catch(err => { log('error', err.message) }).finally(() => { this._sweepRunning = false })
      return
    }

    // GET /jobs/:id — SSE stream for job progress (operator-only)
    if (req.method === 'GET' && path.startsWith('/jobs/')) {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized' }))
        return
      }
      const jobId = path.slice(6)
      const job = this._jobs.get(jobId)
      if (!job) {
        res.writeHead(404, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Job not found' }))
        return
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive'
      })
      // Replay past events
      for (const event of job.events) {
        res.write(`data: ${JSON.stringify(event)}\n\n`)
      }
      if (job.done) {
        res.write(`data: ${JSON.stringify({ type: 'end', status: job.status })}\n\n`)
        res.end()
        return
      }
      // Stream new events
      const listener = (event) => {
        res.write(`data: ${JSON.stringify(event)}\n\n`)
        if (event.type === 'done' || event.type === 'error') {
          res.write(`data: ${JSON.stringify({ type: 'end', status: event.type === 'error' ? 'failed' : 'completed' })}\n\n`)
          res.end()
          job.listeners.delete(listener)
        }
      }
      job.listeners.add(listener)
      req.on('close', () => job.listeners.delete(listener))
      return
    }

    // GET /logs — SSE stream of live bridge logs (operator-only)
    if (req.method === 'GET' && path === '/logs') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized' }))
        return
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive'
      })
      // Replay buffer
      for (const entry of this._logs) {
        res.write(`data: ${JSON.stringify(entry)}\n\n`)
      }
      // Stream new
      const listener = (entry) => {
        res.write(`data: ${JSON.stringify(entry)}\n\n`)
      }
      this._logListeners.add(listener)
      req.on('close', () => this._logListeners.delete(listener))
      return
    }

    // GET /rejected-txs — SSE stream of miner-rejected transactions from Teranode gossip.
    // Each event: data: {"txid":"...","reason":"...","ts":unixMs}
    // Sable uses this to detect broadcast failures instantly (<1s) rather than
    // waiting for the 5-minute ARC polling loop. Only available on the forked bridge
    //; always call via bridgeFetchLocal() — unpatched peers return 404.
    if (req.method === 'GET' && path === '/rejected-txs') {
      if (!authenticated && !req._x402Receipt) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized' }))
        return
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Access-Control-Allow-Origin': '*',
        Connection: 'keep-alive'
      })
      res.write(': teranode rejected-tx stream\n\n')
      this._rejectedTxListeners.add(res)
      req.on('close', () => this._rejectedTxListeners.delete(res))
      return
    }

    // GET /blocks — SSE stream of new confirmed blocks from BSV P2P peers.
    // Also receives Teranode block announcements (source:'teranode') which arrive
    // faster than P2P propagation. Each event: data: {"height":N,"hash":"...","time":unixMs}
    if (req.method === 'GET' && path === '/blocks') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Access-Control-Allow-Origin': '*',
        Connection: 'keep-alive'
      })
      // Send current tip immediately so subscriber has a baseline
      if (this._bsvNodeClient) {
        res.write(`data: ${JSON.stringify({
          height: this._bsvNodeClient.bestHeight,
          hash: this._bsvNodeClient.bestHash,
          time: this._bsvNodeClient.lastHeightAt
        })}\n\n`)
      }
      const listener = (data) => res.write(`data: ${JSON.stringify(data)}\n\n`)
      this._blockListeners.add(listener)
      req.on('close', () => this._blockListeners.delete(listener))
      return
    }

    // GET /inscriptions — query indexed inscriptions
    if (req.method === 'GET' && path === '/inscriptions') {
      if (!this._store) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Store not available' }))
        return
      }
      const mime = url.searchParams.get('mime')
      const address = url.searchParams.get('address')
      const limit = Math.min(parseInt(url.searchParams.get('limit') || '50', 10) || 50, 200)
      try {
        const inscriptions = await this._store.getInscriptions({ mime, address, limit })
        const total = await this._store.getInscriptionCount()
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ total, count: inscriptions.length, inscriptions, filters: { mime: mime || null, address: address || null } }))
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: err.message }))
      }
      return
    }

    // GET /address/:addr/history — local sessions first, WoC fallback
    const addrMatch = path.match(/^\/address\/([13][a-km-zA-HJ-NP-Z1-9]{24,33})\/history$/)
    if (req.method === 'GET' && addrMatch) {
      const addr = addrMatch[1]
      const cached = this._addressCache.get(addr)
      if (cached && Date.now() - cached.time < 60000) {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ address: addr, history: cached.data, cached: true }))
        return
      }
      try {
        // Local sessions from LevelDB (source of truth)
        const localSessions = await this._store.getSessions(addr, 2000)
        const seen = new Set(localSessions.map(s => s.txId))
        const history = localSessions.map(s => ({ tx_hash: s.txId, height: -1 }))

        // WoC fallback for older txs + block heights
        try {
          const resp = await this._fetchProvider('https://api.whatsonchain.com/v1/bsv/main/address/' + addr + '/confirmed/history', { signal: AbortSignal.timeout(10000) })
          if (resp.ok) {
            const data = await resp.json()
            const wocHistory = Array.isArray(data) ? data : (data.result || [])
            for (const entry of wocHistory) {
              if (seen.has(entry.tx_hash)) {
                const match = history.find(h => h.tx_hash === entry.tx_hash)
                if (match && entry.height > 0) match.height = entry.height
              } else {
                history.push(entry)
                seen.add(entry.tx_hash)
              }
            }
          }
        } catch {} // WoC failure doesn't block response

        this._addressCache.set(addr, { data: history, time: Date.now() })
        if (this._addressCache.size > 100) {
          const oldest = this._addressCache.keys().next().value
          this._addressCache.delete(oldest)
        }
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ address: addr, history, cached: false }))
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Failed to fetch address history: ' + err.message }))
      }
      return
    }

    // GET /price — cached BSV/USD exchange rate
    if (req.method === 'GET' && path === '/price') {
      const now = Date.now()
      if (!this._priceCache || now - this._priceCache.timestamp > 60000) {
        try {
          const resp = await this._fetchProvider('https://api.whatsonchain.com/v1/bsv/main/exchangerate')
          if (resp.ok) {
            const data = await resp.json()
            this._priceCache = { data, timestamp: now }
          }
        } catch {}
      }
      if (this._priceCache) {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({
          usd: this._priceCache.data.rate || this._priceCache.data.USD,
          currency: 'USD',
          source: 'whatsonchain',
          cached: this._priceCache.timestamp,
          ttl: 60000
        }))
        return
      }
      res.writeHead(503, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: 'Price unavailable' }))
      return
    }

    // GET /fee-rate — miner fee rate in sat/byte (now dynamic from Teranode).
    //
    // satPerByte — recommended rate for ARC broadcast (works with all miners, 1 sat/byte)
    // minerFloor — live miner minimum from Teranode node_status; null before first status msg
    //              Unit: Teranode reports min_mining_tx_fee in BSV/byte; converted to sat/byte.
    //              Confirmed: 1e-6 BSV/byte = 100 sat/byte (SA100 floor, 2026-06-21).
    //              Use minerFloor when submitting to direct miner endpoints or when
    //              prioritizing inclusion by a specific miner.
    if (req.method === 'GET' && path === '/fee-rate') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
      res.end(JSON.stringify({
        satPerByte: 1,  // conservative ARC broadcast rate; works across all miners
        minerFloor: this._lastMinerFeeRate,  // live from Teranode; null until first status msg
        source: this._lastMinerFeeRate !== null ? 'teranode+static' : 'static'
      }))
      return
    }

    // GET /block/:height — block hash lookup by height from the P2P header store.
    //
    // Returns { height, hash, time } where:
    //   height — the queried block height
    //   hash   — block hash in display byte-order (big-endian), as used throughout the platform
    //   time   — unix ms timestamp; populated only for the current best height, null for past blocks
    //
    // 404 if the height is not in the local header store (too old, or bridge not yet synced that far).
    // Store depth depends on how long the bridge has been running and how many headers peers shared.
    // The store always covers from the configured checkpoint height to the current tip.
    //
    // Federation note: this is a local-only read of in-memory P2P header data. Other federation nodes
    // that do not have this patch will return 404 — always call via bridgeFetchLocal(), never via peers.
    const blockHeightMatch = path.match(/^\/block\/(\d+)$/)
    if (req.method === 'GET' && blockHeightMatch) {
      const height = parseInt(blockHeightMatch[1], 10)
      if (!this._bsvNodeClient && this._chainTracker && !this._p2pEnabled) {
        const hdr = await this._chainTracker.headerAt(height)
        if (!hdr) {
          res.writeHead(404, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
          res.end(JSON.stringify({ error: 'No validated header at height ' + height }))
          return
        }
        const tip = this._chainTracker.tip
        res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ height, hash: hdr.hash, time: tip && tip.height === height ? (this._headerSource && this._headerSource.lastAdvanceAt) || null : null }))
        return
      }
      if (!this._bsvNodeClient) {
        res.writeHead(503, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ error: 'BSV P2P node client not connected' }))
        return
      }
      const hash = this._bsvNodeClient.hashAtHeight(height)
      if (!hash) {
        res.writeHead(404, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
        res.end(JSON.stringify({ error: 'Block not found at height ' + height }))
        return
      }
      const time = (height === this._bsvNodeClient.bestHeight) ? this._bsvNodeClient.lastHeightAt : null
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
      res.end(JSON.stringify({ height, hash, time }))
      return
    }

    // GET /spv/:txid — merkle proof for a confirmed transaction.
    //
    // Source priority:
    //   1. In-memory cache   — immutable once confirmed; hit on repeat requests
    //   2. Local store       — proof stored when bridge indexed this tx from a block
    //   3. WoC on-demand     — fetch tx info + full block, compute proof locally
    //
    // The WoC /tx/{txid}/proof endpoint is defunct. Instead we:
    //   a. GET /v1/bsv/main/tx/{txid}            → blockhash, blockheight
    //   b. GET /v1/bsv/main/block/hash/{hash}    → full tx list, merkleroot
    //   c. Compute merkle proof from tx list + txid index (SHA256d sibling walk)
    //
    // Proofs are cached indefinitely — they are immutable once a tx is confirmed.
    const spvMatch = path.match(/^\/spv\/([0-9a-fA-F]{64})$/)
    if (req.method === 'GET' && spvMatch) {
      const txid = spvMatch[1].toLowerCase()
      const jsonHeaders = { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }

      // 1. Return from in-memory cache immediately if available
      if (this._spvCache.has(txid)) {
        await this._spvRespond(req, res, url, this._spvCache.get(txid), jsonHeaders)
        return
      }

      // 2. Try local store (indexed by bridge's own block scanning)
      if (this._store) {
        try {
          const block = await this._store.getTxBlock(txid)
          if (block && block.proof) {
            // Enrich with merkleRoot from header store so clients can verify without trusting peers
            const header = await this._store.getHeaderByHash(block.blockHash).catch(() => null)
            const result = {
              txid,
              blockHash: block.blockHash,
              height: block.height,
              merkleRoot: header?.merkleRoot ?? null,
              proof: block.proof,   // { nodes: string[], index: number }
              source: 'store'
            }
            this._cacheSpv(txid, result)
            await this._spvRespond(req, res, url, result, jsonHeaders)
            return
          }
        } catch { /* fall through to WoC */ }
      }

      // 3. On-demand proof via WoC block API (works even when /tx/{txid}/proof is unavailable)
      try {
        // a. Get tx confirmation info — blockhash + blockheight
        const txRes = await this._fetchProvider(`https://api.whatsonchain.com/v1/bsv/main/tx/${txid}`, {
          signal: AbortSignal.timeout(10_000)
        })
        if (!txRes.ok) {
          res.writeHead(txRes.status === 404 ? 404 : 502, jsonHeaders)
          res.end(JSON.stringify({ error: txRes.status === 404 ? 'tx not found' : 'upstream error' }))
          return
        }
        const txData = await txRes.json()
        if (!txData.blockhash || !txData.blockheight) {
          // unconfirmed — in mempool
          res.writeHead(404, jsonHeaders)
          res.end(JSON.stringify({ error: 'tx not yet confirmed' }))
          return
        }

        // b. Fetch full block to get ordered tx list + merkleroot
        const blockRes = await this._fetchProvider(
          `https://api.whatsonchain.com/v1/bsv/main/block/hash/${txData.blockhash}`,
          { signal: AbortSignal.timeout(15_000) }
        )
        if (!blockRes.ok) {
          res.writeHead(502, jsonHeaders)
          res.end(JSON.stringify({ error: 'block fetch failed' }))
          return
        }
        const blockData = await blockRes.json()
        const txList = blockData.tx
        if (!Array.isArray(txList) || txList.length === 0) {
          res.writeHead(502, jsonHeaders)
          res.end(JSON.stringify({ error: 'block tx list unavailable' }))
          return
        }

        // c. Find txid index
        const txIndex = txList.indexOf(txid)
        if (txIndex === -1) {
          res.writeHead(502, jsonHeaders)
          res.end(JSON.stringify({ error: 'txid not found in block tx list' }))
          return
        }

        // d. Compute merkle proof — sibling hashes leaf→root in internal byte order
        const proof = computeMerkleProof(txList, txIndex)

        const result = {
          txid,
          blockHash: txData.blockhash,
          height: txData.blockheight,
          merkleRoot: blockData.merkleroot,
          proof,  // { nodes: string[], index: number }
          source: 'woc-computed'
        }

        // Cap cache size to avoid unbounded growth
        this._cacheSpv(txid, result)
        await this._spvRespond(req, res, url, result, jsonHeaders)
      } catch (e) {
        res.writeHead(502, jsonHeaders)
        res.end(JSON.stringify({ error: 'proof computation failed: ' + e.message }))
      }
      return
    }

    // GET /tokens — list all deployed tokens
    if (req.method === 'GET' && path === '/tokens') {
      if (!this._store) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Store not available' }))
        return
      }
      const tokens = await this._store.listTokens()
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ tokens }))
      return
    }

    // GET /token/:tick — token deploy info
    const tokenMatch = path.match(/^\/token\/([^/]+)$/)
    if (req.method === 'GET' && tokenMatch) {
      if (!this._store) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Store not available' }))
        return
      }
      const token = await this._store.getToken(tokenMatch[1])
      if (!token) {
        res.writeHead(404, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Token not found' }))
        return
      }
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(token))
      return
    }

    // GET /token/:tick/balance/:scriptHash — token balance for owner
    const balMatch = path.match(/^\/token\/([^/]+)\/balance\/([0-9a-f]{64})$/)
    if (req.method === 'GET' && balMatch) {
      if (!this._store) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Store not available' }))
        return
      }
      const tick = balMatch[1]
      const ownerScriptHash = balMatch[2]
      const balance = await this._store.getTokenBalance(tick, ownerScriptHash)
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ tick, ownerScriptHash, balance }))
      return
    }

    // GET /tx/:txid/status — tx lifecycle state
    const statusMatch = path.match(/^\/tx\/([0-9a-f]{64})\/status$/)
    if (req.method === 'GET' && statusMatch) {
      if (!this._store) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Store not available' }))
        return
      }
      const txid = statusMatch[1]
      const status = await this._store.getTxStatus(txid)
      const block = await this._store.getTxBlock(txid)
      if (!status) {
        res.writeHead(404, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Transaction not found' }))
        return
      }
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ txid, ...status, block: block || undefined }))
      return
    }

    // GET /proof/:txid — merkle proof for confirmed tx
    const proofMatch = path.match(/^\/proof\/([0-9a-f]{64})$/)
    if (req.method === 'GET' && proofMatch) {
      if (!this._store) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Store not available' }))
        return
      }
      const txid = proofMatch[1]
      const block = await this._store.getTxBlock(txid)
      if (!block || !block.proof) {
        res.writeHead(404, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Proof not available' }))
        return
      }
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ txid, blockHash: block.blockHash, height: block.height, proof: block.proof }))
      return
    }

    // GET /inscription/:txid/:vout/content — serve raw inscription content
    const inscMatch = path.match(/^\/inscription\/([0-9a-f]{64})\/(\d+)\/content$/)
    if (req.method === 'GET' && inscMatch) {
      if (!this._store) {
        res.writeHead(500, { 'Content-Type': 'text/plain' })
        res.end('Store not available')
        return
      }
      try {
        const record = await this._store.getInscription(inscMatch[1], parseInt(inscMatch[2], 10))
        if (!record) {
          res.writeHead(404, { 'Content-Type': 'text/plain' })
          res.end('Not found')
          return
        }
        // Resolve content: inline hex first, then CAS fallback
        let buf = record.content ? Buffer.from(record.content, 'hex') : null
        if (!buf && record.contentHash) {
          buf = await this._store.getContentBytes(record.contentHash)
        }
        if (!buf) {
          res.writeHead(404, { 'Content-Type': 'text/plain' })
          res.end('Content not available')
          return
        }
        res.writeHead(200, {
          'Content-Type': record.contentType || 'application/octet-stream',
          'Content-Length': buf.length,
          'Cache-Control': 'public, max-age=31536000, immutable'
        })
        res.end(buf)
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'text/plain' })
        res.end(err.message)
      }
      return
    }

    // POST /scan-address — scan an address for inscriptions via WhatsOnChain
    if (req.method === 'POST' && path === '/scan-address') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized' }))
        return
      }
      if (!this._store) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Store not available' }))
        return
      }
      let parsedBody
      try { parsedBody = await this._readBody(req) } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'invalid_json' }))
        return
      }
      try {
          const { address } = parsedBody
          if (!address || typeof address !== 'string' || address.length < 25 || address.length > 35) {
            res.writeHead(400, { 'Content-Type': 'application/json' })
            res.end(JSON.stringify({ error: 'Invalid address' }))
            return
          }

          // Stream progress via SSE
          res.writeHead(200, {
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache',
            'Connection': 'keep-alive',
            'Access-Control-Allow-Origin': '*'
          })

          const result = await scanAddress(address, this._store, (progress) => {
            res.write('data: ' + JSON.stringify(progress) + '\n\n')
          })

          res.write('data: ' + JSON.stringify({ phase: 'complete', result }) + '\n\n')
          res.end()
        } catch (err) {
          if (!res.headersSent) {
            res.writeHead(500, { 'Content-Type': 'application/json' })
            res.end(JSON.stringify({ error: err.message }))
          } else {
            res.write('data: ' + JSON.stringify({ phase: 'error', error: err.message }) + '\n\n')
            res.end()
          }
        }
      return
    }

    // POST /rebuild-inscription-index — deduplicate and rebuild secondary indexes
    if (req.method === 'POST' && path === '/rebuild-inscription-index') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Unauthorized' }))
        return
      }
      if (!this._store) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Store not available' }))
        return
      }
      try {
        const count = await this._store.rebuildInscriptionIndex()
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ rebuilt: count }))
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: err.message }))
      }
      return
    }

    // GET /apps — app health, SSL, and usage data
    if (req.method === 'GET' && path === '/apps') {
      const apps = []
      if (this._config.apps) {
        for (const app of this._config.apps) {
          const entry = this._appChecks.get(app.url) || { checks: [], lastError: null }
          const checks = entry.checks
          const checksUp = checks.filter(c => c.up).length
          const latest = checks.length > 0 ? checks[checks.length - 1] : null

          let ssl = null
          try {
            const hostname = new URL(app.url).hostname
            const cached = this._appSSLCache.get(hostname)
            if (cached && cached.data && Date.now() - cached.checkedAt < 3600000) {
              ssl = cached.data
            } else if (this._dialPolicy && this._dialPolicy.hasTor && this._dialPolicy.mode === 'all') {
              // The check is a direct TLS connection; under tor.dial "all" nothing may bypass Tor.
              if (!this._loggedOnce.has('ssl-skip')) {
                this._loggedOnce.add('ssl-skip')
                this._errorLog('[apps] SSL certificate checks are skipped: tor.dial is "all" and the check would connect directly, bypassing Tor')
              }
            } else {
              ssl = await this._checkSSL(hostname)
              this._appSSLCache.set(hostname, { data: ssl, checkedAt: Date.now() })
            }
          } catch {}

          const usage = this._requestTracker.get(app.bridgeDomain) || { total: 0, endpoints: {}, lastSeen: null }

          apps.push({
            name: app.name,
            url: app.url,
            bridgeDomain: app.bridgeDomain,
            health: {
              status: latest ? (latest.up ? 'online' : 'offline') : 'unknown',
              statusCode: latest ? latest.statusCode : 0,
              responseTimeMs: latest ? latest.responseTimeMs : 0,
              lastCheck: latest ? latest.timestamp : null,
              lastError: entry.lastError,
              uptimePercent: checks.length > 0 ? Math.round((checksUp / checks.length) * 1000) / 10 : 0,
              checksTotal: checks.length,
              checksUp
            },
            ssl,
            usage: {
              totalRequests: usage.total,
              endpoints: { ...usage.endpoints },
              lastSeen: usage.lastSeen
            }
          })
        }
      }
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ apps }))
      return
    }

    // GET /x402 — payment gate stats (operator-only details when authenticated)
    if (req.method === 'GET' && path === '/x402') {
      const x402Config = this._config.x402 || {}
      const enabled = !!(x402Config.enabled && x402Config.payTo)
      const result = {
        enabled,
        payTo: x402Config.payTo || '',
        endpoints: []
      }

      // Build pricing table
      if (x402Config.endpoints) {
        for (const [key, satoshis] of Object.entries(x402Config.endpoints)) {
          const colonIdx = key.indexOf(':')
          if (colonIdx === -1) continue
          result.endpoints.push({
            method: key.slice(0, colonIdx),
            path: key.slice(colonIdx + 1),
            satoshis
          })
        }
      }

      // Read receipts from LevelDB if store is available
      if (this._store && this._store._paymentReceipts) {
        let totalReceipts = 0
        let totalSatsEarned = 0n
        let pendingClaims = 0
        const recentReceipts = []
        const now = Date.now()
        const oneDayAgo = now - 86400000
        const oneWeekAgo = now - 604800000
        let todaySats = 0n
        let weekSats = 0n

        try {
          for await (const [key, val] of this._store._paymentReceipts.iterator({ gte: 'u!', lt: 'u~' })) {
            if (val.status === 'receipt') {
              totalReceipts++
              const paid = BigInt(val.satoshisPaid || val.satoshisRequired || '0')
              totalSatsEarned += paid
              if (val.createdAt && val.createdAt > oneDayAgo) todaySats += paid
              if (val.createdAt && val.createdAt > oneWeekAgo) weekSats += paid
              if (recentReceipts.length < 20) {
                recentReceipts.push({
                  txid: val.txid || key.slice(2),
                  satoshisPaid: (val.satoshisPaid || val.satoshisRequired || '0'),
                  endpoint: val.endpointKey || val.endpoint || '',
                  createdAt: val.createdAt || null
                })
              }
            } else if (val.status === 'claimed') {
              pendingClaims++
            }
          }
        } catch {}

        result.revenue = {
          totalReceipts,
          totalSatsEarned: totalSatsEarned.toString(),
          todaySats: todaySats.toString(),
          weekSats: weekSats.toString(),
          pendingClaims
        }
        if (authenticated) {
          result.recentReceipts = recentReceipts.reverse()
        }
      }

      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(result))
      return
    }

    // POST /config/network-modes — operator-only: write allTor / p2p.enabled / teranode.enabled to the config file.
    // Takes effect only after a restart (nothing is built or torn down at runtime). The RESULTING config is checked with
    // validateAllTor, so all-Tor can be turned off, and p2p/teranode can be turned on only when all-Tor ends up off.
    // Refused unless the request carries the operator status secret (a bridge identity grant is not enough).
    if (req.method === 'POST' && path === '/config/network-modes') {
      const json = (status, o) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)) }
      if (ctx.anonymous || !this._checkAuth(req)) return json(401, { error: 'unauthorized' })
      let body
      try { body = await this._readBody(req, 1024) } catch { return json(400, { error: 'invalid_json' }) }
      const keys = Object.keys(body || {})
      if (!keys.length || keys.some(k => k !== 'allTor' && k !== 'p2p' && k !== 'teranode') || keys.some(k => typeof body[k] !== 'boolean')) {
        return json(400, { error: 'body must be { allTor?: boolean, p2p?: boolean, teranode?: boolean }' })
      }
      try {
        const configDir = this._configDir
        const configPath = join(configDir, 'config.json')
        const onDisk = JSON.parse(readFileSync(configPath, 'utf8'))
        if ('allTor' in body) onDisk.allTor = body.allTor
        if ('p2p' in body) onDisk.p2p = { ...(onDisk.p2p || {}), enabled: body.p2p }
        if ('teranode' in body) onDisk.teranode = { ...(onDisk.teranode || {}), enabled: body.teranode }
        try { validateAllTor(onDisk) } catch (err) { return json(409, { error: 'refused: ' + err.message }) }
        const tmp = configPath + '.tmp'
        writeFileSync(tmp, JSON.stringify(onDisk, null, 2), { mode: 0o600 })
        renameSync(tmp, configPath)
        console.log('[config] network modes written to the config file: ' + JSON.stringify(body) + ' (restart required)')
        return json(200, { ok: true, restartRequired: true, allTor: onDisk.allTor === true, p2p: !(onDisk.p2p && onDisk.p2p.enabled === false), teranode: !(onDisk.teranode && onDisk.teranode.enabled === false) })
      } catch (err) {
        return json(400, { error: err.message })
      }
    }

    // POST /config/dns-seeds — operator-only: write the ordered dnsSeeds list to the config file. Every entry must be one of the
    // known seeds (an arbitrary hostname is never accepted); at least one; duplicates dropped, order kept. Restart required.
    if (req.method === 'POST' && path === '/config/dns-seeds') {
      const json = (status, o) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)) }
      if (ctx.anonymous || !this._checkAuth(req)) return json(401, { error: 'unauthorized' })
      let body
      try { body = await this._readBody(req, 1024) } catch { return json(400, { error: 'invalid_json' }) }
      const seeds = body && body.seeds
      if (!body || Object.keys(body).some(k => k !== 'seeds') || !Array.isArray(seeds) || !seeds.length) {
        return json(400, { error: 'body must be { seeds: [one or more known DNS seeds] }' })
      }
      if (seeds.some(s => typeof s !== 'string' || !KNOWN_SEEDS.includes(s))) {
        return json(400, { error: 'unknown seed; allowed: ' + KNOWN_SEEDS.join(', ') })
      }
      const clean = [...new Set(seeds)]
      try {
        const configPath = join(this._configDir, 'config.json')
        const onDisk = JSON.parse(readFileSync(configPath, 'utf8'))
        onDisk.dnsSeeds = clean
        const tmp = configPath + '.tmp'
        writeFileSync(tmp, JSON.stringify(onDisk, null, 2), { mode: 0o600 })
        renameSync(tmp, configPath)
        console.log('[config] DNS seeds written to the config file: ' + clean.join(', ') + ' (restart required)')
        return json(200, { ok: true, restartRequired: true, dnsSeeds: clean })
      } catch (err) {
        return json(400, { error: err.message })
      }
    }

    // POST /control/restart — operator-only: ask systemd to restart this service. The reply is sent first; the fixed command runs
    // a moment later, detached, so the response is not cut off. Refused on the restricted (onion) listener and without the status secret.
    if (req.method === 'POST' && path === '/control/restart') {
      const json = (status, o) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)) }
      if (ctx.anonymous || !this._checkAuth(req)) return json(401, { error: 'unauthorized' })
      console.log('[control] restart requested by the operator')
      json(200, { restarting: true })
      const run = typeof this._restartHook === 'function' ? this._restartHook : () => spawn('systemctl', ['--user', 'restart', 'relay-bridge'], { detached: true, stdio: 'ignore' }).unref()
      setTimeout(() => { try { run() } catch (err) { console.error('[control] restart failed: ' + err.message) } }, 750)
      return
    }

    // PATCH /x402 — update x402 settings (operator-only)
    if (req.method === 'PATCH' && path === '/x402') {
      if (!authenticated) {
        res.writeHead(401, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'unauthorized' }))
        return
      }

      try {
        const chunks = []
        for await (const chunk of req) chunks.push(chunk)
        const body = JSON.parse(Buffer.concat(chunks).toString())

        // Update in-memory config
        if (!this._config.x402) this._config.x402 = {}
        if (body.enabled !== undefined) this._config.x402.enabled = !!body.enabled
        if (body.payTo !== undefined) this._config.x402.payTo = String(body.payTo)
        if (body.endpoints !== undefined && typeof body.endpoints === 'object') {
          // Validate all prices are non-negative safe integers
          for (const [key, price] of Object.entries(body.endpoints)) {
            if (!Number.isSafeInteger(price) || price < 0) {
              res.writeHead(400, { 'Content-Type': 'application/json' })
              res.end(JSON.stringify({ error: `Invalid price for ${key}: must be a non-negative integer` }))
              return
            }
          }
          this._config.x402.endpoints = body.endpoints
        }

        // Write config to disk
        const configDir = this._configDir
        const configPath = join(configDir, 'config.json')
        writeFileSync(configPath, JSON.stringify(this._config, null, 2))

        // Recreate payment gate with new settings
        if (this._config.x402.enabled && this._config.x402.payTo && this._store) {
          try {
            const fetchTx = (txid, opts) => wocFetchTx(txid, opts)
            this._paymentGate = createPaymentGate(this._config, this._store, fetchTx)
          } catch (err) {
            console.error('[x402] Failed to recreate payment gate:', err.message)
            this._paymentGate = null
          }
        } else {
          this._paymentGate = null
        }
        this._buildCombinedGate()

        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ ok: true, x402: this._config.x402 }))
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: err.message }))
      }
      return
    }

    // GET /health — MCP/CLI compatibility
    if (req.method === 'GET' && path === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(await this.buildHealth()))
      return
    }

    // GET /api/bsv-peers — connected BSV P2P peer IPs (for DNS seed crawler)
    if (req.method === 'GET' && path === '/api/bsv-peers') {
      const list = this._bsvNodeClient ? this._bsvNodeClient.peerList : []
      const connected = list.filter(p => p.connected && p.handshake)
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(connected.map(p => ({
        host: p.host,
        height: p.bestHeight,
        userAgent: p.userAgent
      }))))
      return
    }

    // GET /api/crawler/health — proxy to local crawler (Alpha only, returns available:false if no crawler)
    if (req.method === 'GET' && path === '/api/crawler/health') {
      try {
        const r = await fetch('http://localhost:8053/health', { signal: AbortSignal.timeout(2000) })
        const data = await r.json()
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ available: true, ...data }))
      } catch {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ available: false }))
      }
      return
    }

    // GET /api/crawler/peers — proxy to local crawler /peers
    if (req.method === 'GET' && path === '/api/crawler/peers') {
      try {
        const r = await fetch('http://localhost:8053/peers', { signal: AbortSignal.timeout(3000) })
        const data = await r.json()
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ available: true, peers: data }))
      } catch {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ available: false, peers: [] }))
      }
      return
    }

    // GET /api/address/:addr/mempool — unconfirmed txs from bridge mempool
    const mempoolMatch = path.match(/^\/api\/address\/([13][a-km-zA-HJ-NP-Z1-9]{24,33})\/mempool$/)
    if (req.method === 'GET' && mempoolMatch) {
      const addr = mempoolMatch[1]
      const results = []
      if (this._txRelay) {
        let hash160
        try { hash160 = addressToHash160(addr) } catch {}
        if (hash160) {
          const watchSet = new Set([hash160])
          for (const [txid, rawHex] of this._txRelay.mempool) {
            try {
              const parsed = parseTx(rawHex)
              for (const out of parsed.outputs) {
                if (out.hash160 && watchSet.has(out.hash160)) {
                  results.push({ txid, vout: out.vout, satoshis: out.satoshis, height: -1 })
                }
              }
            } catch {}
          }
        }
      }
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(results))
      return
    }

    // GET /api/address/:addr/unspent — local store first, GorillaPool fallback
    const unspentMatch = path.match(/^\/api\/address\/([13][a-km-zA-HJ-NP-Z1-9]{24,33})\/unspent$/)
    if (req.method === 'GET' && unspentMatch) {
      const addr = unspentMatch[1]

      // Auto-watch this address so future P2P txs are tracked locally
      if (this._addressWatcher) {
        try { this._addressWatcher.watchAddress(addr) } catch {}
      }

      // Query both local store and GorillaPool in parallel, merge, dedupe
      const localPromise = this._store
        ? this._store.getUnspentByAddress(addr).catch(() => [])
        : Promise.resolve([])
      const gpPromise = this._fetchProvider(
        `https://ordinals.gorillapool.io/api/txos/address/${addr}/unspent`,
        { signal: AbortSignal.timeout(10000) }
      ).then(r => r.ok ? r.json() : []).then(d => Array.isArray(d) ? d.filter(u => isP2pkhUtxoEntry(u)) : []).catch(() => [])

      const [localUtxos, gpData] = await Promise.all([localPromise, gpPromise])

      // Debug logs removed
      // Merge GP + local, filtering out UTXOs spent by recent broadcasts.
      // GP is authoritative for confirmed UTXOs but doesn't know about
      // unconfirmed spends. Local store tracks both new outputs and spends.
      const seen = new Set()
      const merged = []

      // Start with GP data — GP is authoritative for confirmed UTXOs
      for (const u of gpData) {
        const key = `${u.txid}:${u.vout}`
        if (seen.has(key)) continue
        let spent = false
        if (this._store) {
          try { spent = await this._store.isInputSpent(u.txid, u.vout) } catch {}
        }
        // GP is authoritative for confirmed UTXOs. If GP says unspent AND
        // confirmed (height > 0), our local spentInputs entry is stale.
        if (spent && u.height > 0 && this._store) {
          console.log(`[ghost-fix] Clearing stale spent entry: ${key} (GP height ${u.height})`)
          try { await this._store.clearSpentInput(u.txid, u.vout) } catch {}
          spent = false
        }
        if (!spent) { seen.add(key); merged.push({ tx_hash: u.txid, tx_pos: u.vout, value: Number(u.satoshis), height: u.height || -1 }) }
      }

      // Add local unspent UTXOs that GP doesn't have — but ONLY if recent.
      // GP is truth for the confirmed UTXO set. If GP doesn't have it, it's
      // either a very recent broadcast (not yet indexed) or a ghost UTXO
      // (spent on-chain but local store never saw the spending tx).
      // Only include local-only UTXOs created in the last 120 seconds.
      const recentCutoff = Date.now() - 120000
      for (const u of localUtxos) {
        const key = `${u.txid}:${u.vout}`
        if (seen.has(key)) continue
        // Only include if recently added (unconfirmed broadcast we just did)
        if (u.addedAt && u.addedAt > recentCutoff) {
          seen.add(key)
          merged.push({ tx_hash: u.txid, tx_pos: u.vout, value: Number(u.satoshis), height: -1 })
        } else {
          // Ghost UTXO — GP doesn't have it, it's old. Mark as spent.
          if (this._store) {
            try { await this._store.spendUtxo(u.txid, u.vout) } catch {}
          }
        }
      }

      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(merged))
      return
    }

    // GET /api/tx/:txid/propagation — federation-wide confirmation status
    const propMatch = path.match(/^\/api\/tx\/([0-9a-f]{64})\/propagation$/)
    if (req.method === 'GET' && propMatch) {
      const txid = propMatch[1]
      const fed = this._txRelay ? this._txRelay.getConfirmations(txid) : { bridges: 0, totalBsvPeers: 0, confirmations: [] }
      const known = this._txRelay ? this._txRelay.hasSeen(txid) : false
      const inMempool = this._txRelay ? this._txRelay.mempool.has(txid) : false
      res.writeHead(200, { ...this._corsHeaders, 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ txid, known, inMempool, federation: fed }))
      return
    }

    // GET /api/tx/:txid/hex — raw transaction hex
    const hexMatch = path.match(/^\/api\/tx\/([0-9a-f]{64})\/hex$/)
    if (req.method === 'GET' && hexMatch) {
      const txid = hexMatch[1]
      let rawHex = null
      // Mempool first
      if (this._txRelay && this._txRelay.mempool.has(txid)) {
        rawHex = this._txRelay.mempool.get(txid)
      }
      // Local PersistentStore (broadcast-tracked txs)
      if (!rawHex && this._store) {
        try {
          const stored = await this._store.getTx(txid)
          if (stored) rawHex = stored
        } catch {}
      }
      // P2P second
      if (!rawHex && this._bsvNodeClient) {
        try {
          const result = await this._bsvNodeClient.getTx(txid, 5000)
          rawHex = result.rawHex
        } catch {}
      }
      // WoC fallback
      if (!rawHex) {
        try {
          const resp = await this._fetchProvider(`https://api.whatsonchain.com/v1/bsv/main/tx/${txid}/hex`)
          if (resp.ok) rawHex = await resp.text()
        } catch {}
      }
      if (rawHex) {
        res.writeHead(200, { 'Content-Type': 'text/plain' })
        res.end(rawHex)
      } else {
        res.writeHead(404, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'tx not found' }))
      }
      return
    }

    // POST /api/broadcast — MCP/CLI compatibility (accepts { rawTx } key)
    if (req.method === 'POST' && path === '/api/broadcast') {
      const body = await this._readBroadcastBody(req, res, authenticated || !!req._x402Receipt)
      if (body === null) return
      const rawHex = body.rawTx || body.rawHex
      if (!rawHex || typeof rawHex !== 'string') {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'rawTx or rawHex required' }))
        return
      }
      if (!/^[0-9a-fA-F]+$/.test(rawHex) || rawHex.length % 2 !== 0) {
        res.writeHead(400, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Invalid hex string' }))
        return
      }
      const buf = Buffer.from(rawHex, 'hex')
      const hash = createHash('sha256').update(createHash('sha256').update(buf).digest()).digest()
      const txid = Buffer.from(hash).reverse().toString('hex')

      // Store the raw tx for local reads. Marking its inputs SPENT is deliberately deferred until
      // after a miner actually accepts the tx — see the `confirmed` branch below.
      if (this._store) {
        try { await this._store.putTx(txid, rawHex) } catch {}
      }

      // Relay → P2P → ARC → WoC → confirm gossip (lib/broadcast-core.js); a hidden-origin path gets no P2P and no clear mesh relay
      const { confirmed, source: confirmSource, relayPeers } = await runBroadcastWaterfall(
        this._broadcastCtx(), { txid, rawHex })

      if (confirmed) {
        // Mark inputs spent ONLY now, once a miner has actually accepted the tx.
        //
        // This ran BEFORE the waterfall, so ANY hex posted here marked its inputs spent — even when
        // every path rejected it and this handler returned 502 "no miner accepted the transaction".
        // With markInputSpent being first-writer-wins, one rejected broadcast marked an outpoint
        // spent PERMANENTLY, and /spent reported it as such forever.
        //
        // Live consequence (XyaleR testnet, 2026-07-20): a rejected tx BRICKED a marketplace
        // listing — it could no longer be bought (its UTXO read spent) nor cancelled ("already
        // spent — listing is stale"). A rejected broadcast is free, so this was a zero-cost
        // griefing vector against any outpoint an attacker could name.
        if (this._store) {
          try {
            const parsedOk = parseTx(rawHex)
            for (const input of parsedOk.inputs) {
              await this._store.markInputSpent(input.prevTxid, input.prevVout, txid)
            }
          } catch {}
        }
        const fed = this._txRelay ? this._txRelay.getConfirmations(txid) : { bridges: 0, totalBsvPeers: 0, confirmations: [] }
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ txid, peers: relayPeers, confirmed: true, source: confirmSource, federation: fed }))
      } else {
        console.error('[broadcast] ALL PATHS FAILED for', txid.slice(0, 16))
        res.writeHead(502, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Broadcast failed — no miner accepted the transaction', txid }))
      }
      return
    }

    // GET /api/address/:addr/history — local sessions first, WoC fallback (web app compat)
    const apiHistMatch = path.match(/^\/api\/address\/([13][a-km-zA-HJ-NP-Z1-9]{24,33})\/history$/)
    if (req.method === 'GET' && apiHistMatch) {
      const addr = apiHistMatch[1]
      const cached = this._addressCache.get(addr)
      if (cached && Date.now() - cached.time < 60000) {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(cached.data))
        return
      }
      try {
        // Local sessions from LevelDB (source of truth)
        const localSessions = await this._store.getSessions(addr, 2000)
        const seen = new Set(localSessions.map(s => s.txId))
        const history = localSessions.map(s => ({ tx_hash: s.txId, height: -1 }))

        // WoC fallback for older txs + block heights
        try {
          const resp = await this._fetchProvider('https://api.whatsonchain.com/v1/bsv/main/address/' + addr + '/confirmed/history', { signal: AbortSignal.timeout(10000) })
          if (resp.ok) {
            const data = await resp.json()
            const wocHistory = Array.isArray(data) ? data : (data.result || [])
            for (const entry of wocHistory) {
              if (seen.has(entry.tx_hash)) {
                const match = history.find(h => h.tx_hash === entry.tx_hash)
                if (match && entry.height > 0) match.height = entry.height
              } else {
                history.push(entry)
                seen.add(entry.tx_hash)
              }
            }
          }
        } catch {} // WoC failure doesn't block response

        this._addressCache.set(addr, { data: history, time: Date.now() })
        if (this._addressCache.size > 100) {
          const oldest = this._addressCache.keys().next().value
          this._addressCache.delete(oldest)
        }
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify(history))
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'Failed to fetch address history: ' + err.message }))
      }
      return
    }

    // GET /api/address/:addr/balance — local store first, GorillaPool fallback
    const apiBalMatch = path.match(/^\/api\/address\/([13][a-km-zA-HJ-NP-Z1-9]{24,33})\/balance$/)
    if (req.method === 'GET' && apiBalMatch) {
      const addr = apiBalMatch[1]

      // Auto-watch
      if (this._addressWatcher) {
        try { this._addressWatcher.watchAddress(addr) } catch {}
      }

      // Query both sources in parallel, merge, dedupe, sum
      const localBal = this._store
        ? this._store.getUnspentByAddress(addr).catch(() => [])
        : Promise.resolve([])
      const gpBal = this._fetchProvider(
        `https://ordinals.gorillapool.io/api/txos/address/${addr}/unspent`,
        { signal: AbortSignal.timeout(10000) }
      ).then(r => r.ok ? r.json() : []).then(d => Array.isArray(d) ? d.filter(u => isP2pkhUtxoEntry(u)) : []).catch(() => [])

      const [localUtxos, gpData] = await Promise.all([localBal, gpBal])
      // GP is authoritative — it tracks the real UTXO set.
      // Local store only used as fallback when GP is down/empty.
      const seen = new Set()
      let confirmed = 0
      const source = gpData.length > 0 ? gpData : localUtxos
      for (const u of source) {
        const key = `${u.txid}:${u.vout}`
        if (!seen.has(key)) { seen.add(key); confirmed += u.satoshis || 0 }
      }
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ confirmed, unconfirmed: 0 }))
      return
    }

    // GET /api/tx/:txid — parsed tx JSON from bridge data (mempool/store/P2P)
    const apiTxMatch = path.match(/^\/api\/tx\/([0-9a-f]{64})$/)
    if (req.method === 'GET' && apiTxMatch) {
      const txid = apiTxMatch[1]
      let rawHex = null
      // Mempool first
      if (this._txRelay && this._txRelay.mempool.has(txid)) {
        rawHex = this._txRelay.mempool.get(txid)
      }
      // Local PersistentStore
      if (!rawHex && this._store) {
        try {
          const stored = await this._store.getTx(txid)
          if (stored) rawHex = stored
        } catch {}
      }
      // P2P
      if (!rawHex && this._bsvNodeClient) {
        try {
          const result = await this._bsvNodeClient.getTx(txid, 5000)
          rawHex = result.rawHex
        } catch {}
      }
      if (!rawHex) {
        res.writeHead(404, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'tx not found' }))
        return
      }
      try {
        const buf = Buffer.from(rawHex, 'hex')
        let pos = 4
        const readVarint = () => {
          const first = buf[pos++]
          if (first < 0xfd) return first
          if (first === 0xfd) { const v = buf.readUInt16LE(pos); pos += 2; return v }
          if (first === 0xfe) { const v = buf.readUInt32LE(pos); pos += 4; return v }
          const v = Number(buf.readBigUInt64LE(pos)); pos += 8; return v
        }
        const inCount = readVarint()
        for (let i = 0; i < inCount; i++) {
          pos += 32 + 4
          const scriptLen = readVarint()
          pos += scriptLen + 4
        }
        const outCount = readVarint()
        const vout = []
        for (let i = 0; i < outCount; i++) {
          const satoshis = Number(buf.readBigUInt64LE(pos)); pos += 8
          const scriptLen = readVarint()
          const scriptHex = buf.subarray(pos, pos + scriptLen).toString('hex')
          pos += scriptLen
          vout.push({ value: satoshis / 1e8, n: i, scriptPubKey: { hex: scriptHex } })
        }
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ txid, vout }))
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ error: 'tx parse failed: ' + err.message }))
      }
      return
    }

    // GET /api/mesh/status — alias for /status (web app compat)
    if (req.method === 'GET' && path === '/api/mesh/status') {
      const status = await this.getStatus({ authenticated, anonymous: !!ctx.anonymous })
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(status))
      return
    }

    res.writeHead(404)
    res.end('Not Found')
  }

  /**
   * Stop the HTTP server.
   * @returns {Promise<void>}
   */
  async stop () {
    this.stopAppMonitoring()
    if (this._meshSummary) await this._meshSummary.stop()
    if (this._fetchRoute) { configureFetch(null); this._fetchRoute = null }
    if (this._claimSweepTimer) { clearInterval(this._claimSweepTimer); this._claimSweepTimer = null }
    // g-Gamma-flap-fix: stop tx cleanup BEFORE closing HTTP — and wait for
    // any in-flight iteration to break out, so the caller's subsequent
    // store.close() doesn't orphan a LevelDB iterator and spam errors.
    await this.stopTxCleanup()
    return new Promise((resolve) => {
      if (this._server) {
        // Force-close keep-alive sockets so close() resolves immediately (Node 18.2+)
        if (typeof this._server.closeAllConnections === 'function') {
          this._server.closeAllConnections()
        }
        this._server.close(() => resolve())
        this._server = null
      } else {
        resolve()
      }
    })
  }

  /**
   * Get the port this server is configured to use.
   * @returns {number}
   */
  get port () {
    return this._port
  }
}

// ---------------------------------------------------------------------------
// Merkle proof helpers
// ---------------------------------------------------------------------------

function sha256d (data) {
  return createHash('sha256').update(
    createHash('sha256').update(data).digest()
  ).digest()
}

/**
 * Compute a merkle proof for a transaction in a block.
 *
 * @param {string[]} txids — ordered list of all txids in the block (display order / big-endian)
 * @param {number}   txIndex — position of the target tx in txids
 * @returns {{ nodes: string[], index: number }}
 *   nodes: sibling hashes leaf→root in internal byte order (hex)
 *   index: txIndex (so callers don't have to track it separately)
 */
function computeMerkleProof (txids, txIndex) {
  // Work in internal byte order (reversed from display order)
  let level = txids.map(id => Buffer.from(id, 'hex').reverse())
  let idx = txIndex
  const nodes = []

  while (level.length > 1) {
    // Sibling is the partner at this level; duplicate last entry if odd length
    const siblingIdx = idx ^ 1
    const sibling = level[siblingIdx < level.length ? siblingIdx : idx]
    nodes.push(Buffer.from(sibling).reverse().toString('hex'))  // back to display order for storage

    // Build next level up
    const next = []
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]
      const right = level[i + 1] ?? level[i]  // duplicate last if odd
      next.push(sha256d(Buffer.concat([left, right])))
    }
    level = next
    idx = Math.floor(idx / 2)
  }

  return { nodes, index: txIndex }
}
