import { KeyedTokenBucket } from './rate-limit.js'

/**
 * HTTP routes over the validated header chain (LocalChainTracker). On by default;
 * config.chainTracker.enabled = false turns them off (they then answer 404).
 *
 *   POST /api/v1/chain/merkleroot/verify   the wire shape the SDK BlockHeadersService speaks
 *   GET  /api/v1/chain/tip/longest
 *   GET  /chain/header/:height
 *
 * The answer never says CONFIRMED for a height with no validated header.
 */

const HEADERS = { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
const HEX64 = /^[0-9a-fA-F]{64}$/

function send (res, status, body) {
  res.writeHead(status, HEADERS)
  res.end(JSON.stringify(body))
}

function headerView (h) {
  return {
    height: h.height,
    hash: h.hash,
    merkleRoot: h.merkleRoot,
    prevHash: h.prevHash,
    timestamp: h.timestamp,
    bits: h.bits,
    nonce: h.nonce,
    version: h.version
  }
}

export class ChainEndpoints {
  /**
   * @param {object} opts
   * @param {import('./chain-tracker.js').LocalChainTracker} opts.tracker
   * @param {object} [opts.config] — config.chainTracker
   * @param {() => number} [opts.getPeerCount]
   * @param {(req, max:number) => Promise<any>} opts.readBody
   */
  constructor ({ tracker, config = {}, getPeerCount = () => 0, readBody, now = Date.now }) {
    this.tracker = tracker
    this.maxBatch = config.maxBatch || 100
    this.maxTipAgeSec = config.maxTipAgeSec || 7200
    this.minPeers = config.minPeers ?? 1
    this.getPeerCount = getPeerCount
    this.readBody = readBody
    this._now = now
    const perMin = config.ratePerMinute || 600
    this._bucket = new KeyedTokenBucket({ capacity: Math.max(10, Math.floor(perMin / 6)), refillPerSec: perMin / 60 })
  }

  /** @returns {Promise<boolean>} true when the request was handled */
  async handle (req, res, path) {
    const isVerify = req.method === 'POST' && path === '/api/v1/chain/merkleroot/verify'
    const isTip = req.method === 'GET' && path === '/api/v1/chain/tip/longest'
    const hm = req.method === 'GET' ? path.match(/^\/chain\/header\/(\d{1,9})$/) : null
    if (!isVerify && !isTip && !hm) return false

    const source = req.socket?.remoteAddress || 'unknown'
    if (!this._bucket.take(source)) {
      send(res, 429, { error: 'rate limited' })
      return true
    }

    if (isVerify) await this._verify(req, res)
    else if (isTip) await this._tip(res)
    else await this._header(res, parseInt(hm[1], 10))
    return true
  }

  async _verify (req, res) {
    let entries
    try {
      entries = await this.readBody(req, 65536)
    } catch (e) {
      if (e && e.status === 413) return send(res, 413, { error: 'request too large' })
      return send(res, 400, { error: 'body must be JSON' })
    }
    if (!Array.isArray(entries) || entries.length === 0) return send(res, 400, { error: 'body must be a non-empty array' })
    if (entries.length > this.maxBatch) return send(res, 413, { error: `at most ${this.maxBatch} entries` })
    for (const e of entries) {
      if (!e || !Number.isInteger(e.blockHeight) || e.blockHeight < 0 || typeof e.merkleRoot !== 'string' || !HEX64.test(e.merkleRoot)) {
        return send(res, 400, { error: 'each entry needs an integer blockHeight and a 64 hex character merkleRoot' })
      }
    }
    const confirmations = []
    let invalid = false
    let allConfirmed = true
    for (const e of entries) {
      const h = await this.tracker.headerAt(e.blockHeight)
      let state
      if (!h) state = 'UNABLE_TO_VERIFY'
      else if (h.merkleRoot === e.merkleRoot.toLowerCase()) state = 'CONFIRMED'
      else state = 'INVALID'
      if (state !== 'CONFIRMED') allConfirmed = false
      if (state === 'INVALID') invalid = true
      confirmations.push({
        blockHash: h ? h.hash : null,
        blockHeight: e.blockHeight,
        merkleRoot: e.merkleRoot.toLowerCase(),
        confirmation: state
      })
    }
    const confirmationState = invalid ? 'INVALID' : allConfirmed ? 'CONFIRMED' : 'UNABLE_TO_VERIFY'
    send(res, 200, { confirmationState, confirmations })
  }

  async _tip (res) {
    const tip = this.tracker.tip
    if (!tip) return send(res, 503, { error: 'no validated header yet' })
    const ageSec = this._now() / 1000 - tip.timestamp
    if (ageSec > this.maxTipAgeSec) return send(res, 503, { error: 'validated tip is stale', height: tip.height })
    const peers = this.getPeerCount()
    if (peers < this.minPeers) return send(res, 503, { error: 'too few BSV peers connected', peers })
    send(res, 200, {
      ...headerView(tip),
      validatedAt: this.tracker.validatedAt || null,
      peers
    })
  }

  async _header (res, height) {
    const h = await this.tracker.headerAt(height)
    if (!h) return send(res, 404, { error: 'no validated header at height ' + height })
    send(res, 200, headerView(h))
  }
}
