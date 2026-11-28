import { KeyedTokenBucket } from './rate-limit.js'
import { parseSubmission, SubmissionError, upstreamBodyFor } from './tx-formats.js'
import { runBroadcastWaterfall, mapTxStatus } from './broadcast-core.js'
import { parseTx } from './output-parser.js'
import { proofToMerklePath } from './merkle-formats.js'

/**
 * ARC-shaped broadcast routes, so a standard ARC client (the @bsv/sdk ARC class) can use the
 * bridge as a broadcaster:
 *
 *   POST /v1/tx        one transaction: raw, EF (BRC-30), BEEF (BRC-62/96) or Atomic BEEF (BRC-95)
 *   POST /v1/txs       an array of { rawTx }
 *   GET  /v1/tx/:txid  status
 *   GET  /v1/policy
 *
 * On by default; config.arc.enabled = false turns the routes off (404).
 *
 * Access (config.arc.access):
 *   "auto" (default)  a bridge bound to loopback (personal mode) is served freely; any other
 *                     bridge needs the status secret, or a payment through the x402 gate where
 *                     x402.endpoints prices POST:/v1/tx. Same as the existing broadcast path.
 *   "auth-or-paid"    always the second rule
 *   "open"            no check
 *
 * A failed broadcast is never answered with a 2xx: the SDK ARC class counts every 2xx as success.
 * Callback headers are read but not acted on (a server that calls client-chosen URLs is a
 * request-forgery risk); clients poll GET /v1/tx/:txid.
 */

const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost'])
const HEX = /^[0-9a-fA-F]+$/
const JSON_HEADERS = { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }

function send (res, status, body) {
  res.writeHead(status, JSON_HEADERS)
  res.end(JSON.stringify(body))
}

const TITLES = {
  400: 'Bad request',
  401: 'Unauthorized',
  402: 'Payment required',
  405: 'Method not allowed',
  413: 'Payload too large',
  429: 'Too many requests',
  461: 'Malformed transaction',
  468: 'Invalid BEEF',
  469: 'Invalid Merkle roots',
  503: 'No network path accepted the transaction'
}

export function arcError (status, detail, extra = {}) {
  return { status, title: TITLES[status] || 'Error', detail, txid: extra.txid || '', extraInfo: extra.extraInfo || '', type: `https://bitcoin-sv.github.io/arc/#/errors?id=_${status}`, instance: '' }
}

/** Read a request body as a Buffer with a hard cap. Rejects with { status: 413 }. */
export function readRawBody (req, max) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    let done = false
    req.on('data', (c) => {
      if (done) return
      size += c.length
      if (size > max) {
        done = true
        reject(Object.assign(new Error('Request body too large'), { status: 413 }))
        return
      }
      chunks.push(c)
    })
    req.on('end', () => { if (!done) { done = true; resolve(Buffer.concat(chunks)) } })
    req.on('error', (e) => { if (!done) { done = true; reject(e) } })
  })
}

export class ArcEndpoints {
  /**
   * @param {object} ctx
   * @param {object} ctx.config — full bridge config
   * @param {object} [ctx.store]
   * @param {object} [ctx.txRelay]
   * @param {() => object|null} ctx.getBsvNodeClient
   * @param {object} [ctx.chainTracker]
   */
  constructor (ctx) {
    this.ctx = ctx
    const c = ctx.config.arc || {}
    this.maxBodyBytes = c.maxBodyBytes || 4194304
    this.maxBatch = c.maxBatch || 20
    this.verifyBeef = c.verifyBeef === 'spv' ? 'spv' : 'structure'
    const perMin = c.ratePerMinute || 60
    this._bucket = new KeyedTokenBucket({ capacity: Math.max(5, Math.floor(perMin / 6)), refillPerSec: perMin / 60 })
  }

  get _node () { return this.ctx.getBsvNodeClient() }

  get _priced () {
    const e = this.ctx.config.x402 && this.ctx.config.x402.endpoints
    return !!(e && e['POST:/v1/tx'] !== undefined)
  }

  _isLoopbackBridge () {
    return LOOPBACK.has(this.ctx.config.statusBindAddress)
  }

  /** @returns {boolean} may this request broadcast? */
  _allowed (req, authenticated) {
    const mode = (this.ctx.config.arc && this.ctx.config.arc.access) || 'auto'
    if (mode === 'open') return true
    if (authenticated || req._x402Receipt) return true
    if (mode === 'auto' && this._isLoopbackBridge()) return true
    return false
  }

  /** @returns {Promise<boolean>} true when handled */
  async handle (req, res, path, { authenticated = false } = {}) {
    const txMatch = req.method === 'GET' ? path.match(/^\/v1\/tx\/([0-9a-fA-F]{64})$/) : null
    const isTx = req.method === 'POST' && path === '/v1/tx'
    const isTxs = req.method === 'POST' && path === '/v1/txs'
    const isPolicy = req.method === 'GET' && path === '/v1/policy'
    if (!txMatch && !isTx && !isTxs && !isPolicy) return false

    if (isPolicy) { this._policy(res); return true }
    if (txMatch) { await this._status(res, txMatch[1].toLowerCase()); return true }

    if (isTxs && this._priced && !authenticated) {
      res.writeHead(405, { ...JSON_HEADERS, Allow: 'POST' })
      res.end(JSON.stringify(arcError(405, 'batches are not offered on a paid route; post transactions one at a time to /v1/tx')))
      return true
    }
    if (!this._allowed(req, authenticated)) {
      send(res, 401, arcError(401, 'Provide the status secret as a Bearer token' + (this._priced ? ' or a valid payment' : '')))
      return true
    }
    const source = req.socket?.remoteAddress || 'unknown'
    if (!this._bucket.take(source)) {
      send(res, 429, arcError(429, 'rate limited'))
      return true
    }
    if (isTxs) await this._txs(req, res)
    else await this._tx(req, res)
    return true
  }

  _policy (res) {
    send(res, 200, {
      policy: { maxtxsizepolicy: this.maxBodyBytes, miningFee: { satoshis: 1, bytes: 1000 } },
      timestamp: new Date().toISOString()
    })
  }

  async _status (res, txid) {
    const { store, txRelay } = this.ctx
    const node = this._node
    let block = null
    let known = false
    let rawHex = null
    if (store) {
      block = await store.getTxBlock(txid).catch(() => null)
      const st = await store.getTxStatus(txid).catch(() => null)
      rawHex = await store.getTx(txid).catch(() => null)
      known = !!(block || st || rawHex)
    }
    if (txRelay && txRelay.mempool && txRelay.mempool.has(txid)) known = true
    const fed = txRelay ? txRelay.getConfirmations(txid) : { bridges: 0 }
    if (fed.bridges > 0) known = true
    if (!known) return send(res, 404, arcError(404, 'transaction not known to this bridge', { txid }))

    const seen = !!(node && node.hasSeenOnNetwork && node.hasSeenOnNetwork(txid))
    let txStatus = 'RECEIVED'
    if (block) txStatus = 'MINED'
    else if (seen) txStatus = 'SEEN_ON_NETWORK'
    else if (fed.bridges > 0) txStatus = 'ACCEPTED_BY_NETWORK'
    send(res, 200, this._okBody(txid, txStatus, `bridges=${fed.bridges}`, block))
  }

  _okBody (txid, txStatus, extraInfo, block) {
    let merklePath = ''
    if (block && block.proof) {
      try { merklePath = proofToMerklePath(txid, block.height, block.proof).toHex() } catch { merklePath = '' }
    }
    return {
      status: 200,
      title: 'OK',
      txid,
      txStatus,
      extraInfo,
      blockHash: block ? block.blockHash : '',
      blockHeight: block ? block.height : 0,
      merklePath,
      competingTxs: null,
      timestamp: new Date().toISOString()
    }
  }

  /** Turn a request body into raw bytes. Throws { status, detail }. */
  _decodeBody (buf, contentType) {
    const ct = (contentType || '').toLowerCase()
    const fail = (detail) => { throw Object.assign(new Error(detail), { status: 400, detail }) }
    const fromHex = (h) => {
      const t = String(h).trim()
      if (!t || !HEX.test(t) || t.length % 2 !== 0) fail('rawTx must be a hex string')
      return Buffer.from(t, 'hex')
    }
    if (ct.includes('octet-stream')) {
      if (buf.length === 0) fail('empty body')
      return buf
    }
    const text = buf.toString('utf8')
    const looksJson = ct.includes('json') || (!ct.includes('text/plain') && /^\s*[{[]/.test(text))
    if (looksJson) {
      let j
      try { j = JSON.parse(text) } catch { fail('body is not valid JSON') }
      if (!j || typeof j !== 'object' || Array.isArray(j) || typeof j.rawTx !== 'string') fail('JSON body needs a rawTx hex string')
      return fromHex(j.rawTx)
    }
    return fromHex(text)
  }

  async _tx (req, res) {
    let buf
    try {
      buf = req._rawBody !== undefined ? req._rawBody : await readRawBody(req, this.maxBodyBytes)
    } catch (e) {
      if (e && e.status === 413) return send(res, 413, arcError(413, `body larger than ${this.maxBodyBytes} bytes`))
      return send(res, 400, arcError(400, 'could not read the body'))
    }
    const callbacks = !!(req.headers['x-callbackurl'] || req.headers['x-callbacktoken'])
    let bytes
    try { bytes = this._decodeBody(buf, req.headers['content-type']) } catch (e) {
      return send(res, 400, arcError(400, e.detail || 'bad request'))
    }
    const out = await this._submit(bytes, { callbacks })
    send(res, out.http, out.body)
  }

  async _txs (req, res) {
    let buf
    try { buf = await readRawBody(req, this.maxBodyBytes) } catch (e) {
      return send(res, e && e.status === 413 ? 413 : 400, arcError(e && e.status === 413 ? 413 : 400, 'could not read the body'))
    }
    let arr
    try { arr = JSON.parse(buf.toString('utf8')) } catch { return send(res, 400, arcError(400, 'body is not valid JSON')) }
    if (!Array.isArray(arr) || arr.length === 0) return send(res, 400, arcError(400, 'body must be a non-empty array of { rawTx }'))
    if (arr.length > this.maxBatch) return send(res, 413, arcError(413, `at most ${this.maxBatch} transactions per batch`))
    const callbacks = !!(req.headers['x-callbackurl'] || req.headers['x-callbacktoken'])
    const results = []
    for (const item of arr) {
      let bytes
      try { bytes = this._decodeBody(Buffer.from(JSON.stringify(item || {})), 'application/json') } catch (e) {
        results.push(arcError(400, e.detail || 'bad request')); continue
      }
      results.push((await this._submit(bytes, { callbacks })).body)
    }
    send(res, 200, results)
  }

  /** @returns {Promise<{ http: number, body: object }>} */
  async _submit (bytes, { callbacks }) {
    const { store, txRelay } = this.ctx
    const node = this._node
    let sub
    try {
      sub = parseSubmission(bytes, { structure: true })
    } catch (e) {
      if (e instanceof SubmissionError) {
        const http = e.code === 'INVALID_BEEF' ? 468 : 461
        return { http, body: arcError(http, e.message) }
      }
      return { http: 461, body: arcError(461, 'transaction does not parse') }
    }
    const info = [`format=${sub.format}`]
    if (callbacks) info.push('callbacks=unsupported')

    // arc.verifyBeef = "spv": check every BUMP root against the validated header chain.
    if (sub.beef && this.verifyBeef === 'spv') {
      const tracker = this.ctx.chainTracker
      const v = sub.beef.verifyValid(false)
      let unchecked = 0
      for (const [height, root] of Object.entries(v.roots || {})) {
        if (!tracker) { unchecked++; continue }
        try {
          if (!(await tracker.isValidRootForHeight(root, Number(height)))) {
            return { http: 469, body: arcError(469, `merkle root at height ${height} does not match the bridge's validated header`, { txid: sub.txid }) }
          }
        } catch (e) {
          if (e && e.code === 'UNKNOWN_HEIGHT') unchecked++
          else return { http: 469, body: arcError(469, 'merkle root check failed', { txid: sub.txid }) }
        }
      }
      if (unchecked > 0) info.push(`rootsUnchecked=${unchecked}`)
    }

    const ctx = this.ctx.getBroadcastCtx ? this.ctx.getBroadcastCtx() : { txRelay, bsvNodeClient: node }
    // Unmined ancestors from a BEEF go first, in dependency order.
    let ancestorsFailed = 0
    for (const a of sub.ancestors) {
      const r = await runBroadcastWaterfall(ctx, { txid: a.txid, rawHex: a.rawHex })
      if (!r.confirmed) ancestorsFailed++
    }
    if (sub.ancestors.length) info.push(`ancestors=${sub.ancestors.length}`)
    if (ancestorsFailed) info.push(`ancestorsNotAccepted=${ancestorsFailed}`)

    const keepOriginal = sub.format === 'ef' || sub.format === 'beef' || sub.format === 'atomic-beef'
    const r = await runBroadcastWaterfall(ctx, {
      txid: sub.txid,
      rawHex: sub.rawHex,
      upstreamBody: keepOriginal ? upstreamBodyFor(sub) : undefined,
      upstreamContentType: 'application/octet-stream'
    })
    if (!r.confirmed) {
      info.push('source=none')
      return { http: 503, body: arcError(503, 'The bridge could not hand the transaction to the network; it may be fine, retry or try another broadcaster', { txid: sub.txid, extraInfo: info.join(' ') }) }
    }

    // A path accepted it: now it is safe to keep it and mark its inputs spent.
    if (store) {
      try { await store.putTx(sub.txid, sub.rawHex) } catch {}
      try {
        const parsed = parseTx(sub.rawHex)
        for (const input of parsed.inputs) await store.markInputSpent(input.prevTxid, input.prevVout, sub.txid)
      } catch {}
    }
    const seen = !!(node && node.hasSeenOnNetwork && node.hasSeenOnNetwork(sub.txid))
    const block = store ? await store.getTxBlock(sub.txid).catch(() => null) : null
    const txStatus = mapTxStatus(r, { seenOnNetwork: seen, mined: !!block })
    info.unshift(`source=${r.source} meshPeers=${r.relayPeers}`)
    return { http: 200, body: this._okBody(sub.txid, txStatus, info.join(' '), block) }
  }
}
