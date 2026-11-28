import { PublicKey, Hash, SatoshisPerKilobyte, createNonce, verifyNonce } from '@bsv/sdk'
import { parseSubmission, SubmissionError, upstreamBodyFor } from './tx-formats.js'
import { runBroadcastWaterfall, strongBroadcast, STRONG_ARC_STATUSES } from './broadcast-core.js'
import { parseTx } from './output-parser.js'
import { BRC29_PROTOCOL } from './bridge-identity.js'

/**
 * BRC-121 (simple 402 payments) and BRC-105 (HTTP service monetisation) verification and
 * settlement. The shapes are in the design, section 4.
 *
 * Money rules, in the order the code applies them (a request that fails any step before the claim
 * costs the payer nothing and leaves nothing behind):
 *
 *   1  headers read and bounded
 *   2  freshness (BRC-121: the time header within 30 s of this clock)
 *   3  BEEF parsed exactly; the subject is the Atomic txid or the last transaction
 *   4  the expected P2PKH script is derived from the bridge key (forSelf) and the sender
 *   5  the output at vout has exactly that script and at least the price
 *   6  CLAIM  u!<txid> and every input outpoint i!<prevTxid>:<vout>, put-if-absent in one step; one
 *      txid buys once, one coin buys once, under any scheme and any route
 *   7  validity: Transaction.verify against the bridge's own validated headers (proves the parents
 *      were mined, NOT that the inputs are unspent)
 *   8  RECORD p!<txid>:<vout> (state 'verified'), durable, before anything is broadcast
 *   9  BROADCAST under the STRONG rule, always: only an upstream ARC status of ACCEPTED_BY_NETWORK,
 *      SEEN_ON_NETWORK or MINED, or a WhatsOnChain 200, counts as accepted. A P2P getdata or inv
 *      request never counts (a node asks for any txid it has not seen, before validating). Only
 *      the unmined ancestors on the subject's own input chain are sent first, one overall deadline.
 *  10  FINALIZE in one atomic batch: receipt, record 'accepted', paid-attempt marker
 *
 * Crashes. A crash after the claim leaves a stale claim, dropped by the claim sweep once it is older
 * than 5 minutes; by then the BRC-121 time window has closed, so a retry works only with a NEW payment
 * (nothing was charged). A crash after the record leaves a record in state 'verified': the coins may
 * or may not be on the network, and the operator decides. A crash after the broadcast leaves the same
 * record; nothing is served twice because the claim (while it lasts), the time window (BRC-121) or the
 * burnt prefix (BRC-105) holds.
 *
 * A payment that came back 'not-broadcast' (weak or unknown result) may be presented again with the
 * SAME transaction, outside the time window (BRC-121) or with its burnt prefix (BRC-105, the prefix
 * claim names the txid), without paying again.
 *
 * BRC-105 note: the derivation prefix and the BRC-104 session nonce both come from createNonce with
 * the bridge key, so a session nonce would pass 'prefix_not_issued'. Harmless: the prefix is still
 * burnt once and the payment must still pay the derived key.
 */

export const MAX_CONCURRENT = 50
const B64 = /^[A-Za-z0-9+/]+={0,2}$/
const DEC = /^[0-9]{1,16}$/
const HEX_PUB = /^0[23][0-9a-fA-F]{64}$/
export const STRONG_ARC = STRONG_ARC_STATUSES
export const BRC121_HEADERS = ['x-bsv-beef', 'x-bsv-sender', 'x-bsv-nonce', 'x-bsv-time', 'x-bsv-vout']
export const BRC121_WINDOW_MS = 30000

/** A simulated process death in tests: the cleanup paths must not run. */
export class SimulatedCrash extends Error {
  constructor (point) { super(`simulated crash after ${point}`); this.simulatedCrash = true; this.point = point }
}

function b64Len (maxBytes) { return Math.ceil(maxBytes / 3) * 4 + 4 }

/** How many times a header name appears on the wire (Node joins repeats with ", "). */
function headerCount (req, name) {
  if (Array.isArray(req.rawHeaders)) {
    let n = 0
    for (let i = 0; i < req.rawHeaders.length; i += 2) if (String(req.rawHeaders[i]).toLowerCase() === name) n++
    return n
  }
  return req.headers[name] === undefined ? 0 : (Array.isArray(req.headers[name]) ? req.headers[name].length : 1)
}

/** @returns {string|null} the header value when present exactly once, else null */
function once (req, name) {
  if (headerCount(req, name) !== 1) return null
  const v = req.headers[name]
  return typeof v === 'string' ? v.trim() : null
}

/** Expected 25-byte P2PKH script (hex) for the key the bridge derives for this invoice and sender. */
export function expectedScript (keyDeriver, invoice, senderHex) {
  const pub = keyDeriver.derivePublicKey(BRC29_PROTOCOL, invoice, senderHex, true)
  const h = Hash.hash160(pub.encode(true))
  return '76a914' + Buffer.from(h).toString('hex') + '88ac'
}

/** Which payment schemes the request carries. */
export function schemesPresent (req) {
  const out = []
  const x = req.headers['x-402-proof']
  if (x !== undefined && String(Array.isArray(x) ? x[0] : x).trim()) out.push('x402')
  if (BRC121_HEADERS.some(h => req.headers[h] !== undefined)) out.push('brc121')
  if (req.headers['x-bsv-payment'] !== undefined) out.push('brc105')
  return out
}

export class PaymentVerifier {
  /**
   * @param {object} o
   * @param {object} o.config
   * @param {object} o.store
   * @param {{ wallet: object, keyDeriver: object, publicKeyHex: string }} o.identity
   * @param {() => object|null} o.getTracker  the validated chain tracker (SDK ChainTracker shape)
   * @param {() => { txRelay: object|null, bsvNodeClient: object|null }} o.getBroadcastCtx
   * @param {() => number} [o.now]
   * @param {(point: string) => Promise<void>|void} [o.crashPoint]  test seam: throw SimulatedCrash
   */
  constructor (o) {
    this.config = o.config
    this.store = o.store
    this.identity = o.identity
    this.getTracker = o.getTracker || (() => null)
    this.getBroadcastCtx = o.getBroadcastCtx
    this.now = o.now || Date.now
    this.crashPoint = o.crashPoint || (() => {})
    const p = o.config.payments || {}
    this.maxBeefBytes = Number.isSafeInteger(p.maxBeefBytes) && p.maxBeefBytes > 0 ? p.maxBeefBytes : 49152
    this.acceptance = p.acceptance === 'spv-only' ? 'spv-only' : 'spv-or-arc'
    this._inflight = new Set()
    this.pollAttempts = Number.isInteger(p.arcPollAttempts) && p.arcPollAttempts >= 0 ? p.arcPollAttempts : 5
    this.pollIntervalMs = Number.isFinite(p.arcPollIntervalMs) && p.arcPollIntervalMs >= 0 ? p.arcPollIntervalMs : 1000
    this.settleDeadlineMs = Number.isFinite(p.settleDeadlineMs) && p.settleDeadlineMs > 0 ? p.settleDeadlineMs : 45000
  }

  _fail (status, error, extra = {}) { return { ok: false, status, body: { error, ...extra } } }

  /** BRC-121 headers -> parsed fields, or { error }. Steps 1 and 2. */
  readBrc121 (req) {
    for (const h of BRC121_HEADERS) {
      if (headerCount(req, h) > 1) return { error: 'duplicate_header' }
      if (once(req, h) === null) return { error: 'missing_headers' }
    }
    const beef = once(req, 'x-bsv-beef')
    const sender = once(req, 'x-bsv-sender')
    const nonce = once(req, 'x-bsv-nonce')
    const time = once(req, 'x-bsv-time')
    const voutS = once(req, 'x-bsv-vout')
    if (nonce.length > 128 || !B64.test(nonce)) return { error: 'bad_nonce' }
    if (!/^[0-9]{1,3}$/.test(voutS)) return { error: 'bad_vout' }
    if (!HEX_PUB.test(sender)) return { error: 'bad_sender' }
    try { PublicKey.fromString(sender) } catch { return { error: 'bad_sender' } }
    if (!DEC.test(time)) return { error: 'bad_time' }
    const stale = Math.abs(this.now() - Number(time)) > BRC121_WINDOW_MS
    if (beef.length > b64Len(this.maxBeefBytes) || !B64.test(beef)) return { error: 'bad_beef' }
    const bytes = Buffer.from(beef, 'base64')
    if (bytes.length === 0 || bytes.length > this.maxBeefBytes) return { error: 'bad_beef' }
    return {
      stale, // outside the 30 s window: only a 'not-broadcast' resubmission of the same txid may pass (checked after the parse)
      bytes,
      sender,
      vout: Number(voutS),
      // BRC-29: the exact text is kept. The suffix is the base64 of the time string as sent.
      derivationPrefix: nonce,
      derivationSuffix: Buffer.from(time, 'utf8').toString('base64')
    }
  }

  /**
   * Steps 3 to 5, no state touched. @returns {{ sub, satoshis } | { error }}
   */
  inspect ({ bytes, vout, derivationPrefix, derivationSuffix, sender, price }) {
    let sub
    try {
      sub = parseSubmission(bytes, { structure: true })
    } catch (e) {
      if (e instanceof SubmissionError) return { error: 'invalid_beef' }
      return { error: 'invalid_beef' }
    }
    if (sub.format !== 'beef' && sub.format !== 'atomic-beef') return { error: 'beef_required' }
    let parsed
    try { parsed = parseTx(sub.rawHex) } catch { return { error: 'invalid_payment' } }
    const out = parsed.outputs[vout]
    if (!out) return { error: 'no_such_output' }
    let script
    try { script = expectedScript(this.identity.keyDeriver, `${derivationPrefix} ${derivationSuffix}`, sender) } catch { return { error: 'invalid_derivation' } }
    if (out.scriptHex !== script) return { error: 'wrong_script' }
    if (!Number.isSafeInteger(out.satoshis) || out.satoshis < price) return { error: 'insufficient_payment' }
    return { sub, satoshis: out.satoshis }
  }

  /** Step 7. @returns {Promise<{ ok: boolean, uncovered?: boolean, error?: string }>} */
  async validate (sub) {
    let tx
    try { tx = sub.beef.findAtomicTransaction(sub.txid) } catch { tx = undefined }
    if (!tx) return { ok: false, error: 'invalid_payment' }
    const tracker = this.getTracker()
    const state = { uncovered: false, mismatch: false, trackerError: false }
    const adapter = {
      isValidRootForHeight: async (root, height) => {
        if (!tracker) { state.uncovered = true; return true }
        try {
          const ok = await tracker.isValidRootForHeight(root, height)
          if (!ok) state.mismatch = true
          return ok
        } catch (e) {
          if (e && e.code === 'UNKNOWN_HEIGHT') { state.uncovered = true; return true }
          state.trackerError = true // the tracker itself failed (store error): not the payer's fault
          return false
        }
      },
      currentHeight: async () => (tracker && tracker.currentHeight ? tracker.currentHeight() : 0)
    }
    let valid = false
    try { valid = await tx.verify(adapter, new SatoshisPerKilobyte(1)) } catch { valid = false }
    if (state.trackerError && !state.mismatch) return { ok: false, status: 503, error: 'tracker_unavailable' }
    if (!valid || state.mismatch) return { ok: false, error: 'invalid_payment' }
    if (state.uncovered && this.acceptance === 'spv-only') return { ok: false, error: 'ancestor_height_not_covered' }
    return { ok: true, uncovered: state.uncovered }
  }

  /**
   * The subject's real input chain: the unmined transactions it spends, transitively, in dependency
   * order (parents first). Anything else in the BEEF is not touched.
   */
  inputChain (sub) {
    let tx
    try { tx = sub.beef.findAtomicTransaction(sub.txid) } catch { tx = undefined }
    const out = []
    const seen = new Set()
    const walk = (t) => {
      for (const input of t.inputs || []) {
        const src = input.sourceTransaction
        if (!src || src.merklePath) continue // proven (or missing) ancestors need no broadcast
        const id = src.id('hex')
        if (seen.has(id)) continue
        seen.add(id)
        walk(src)
        out.push({ txid: id, rawHex: src.toHex() })
      }
    }
    if (tx) walk(tx)
    return out
  }

  /**
   * Step 9: the strong rule, always (see the header). Ancestors on the subject's input chain go first
   * (no P2P), all under one overall deadline. @returns {Promise<boolean>} accepted
   */
  async broadcast (sub, info = {}) {
    const base = this.getBroadcastCtx()
    const deadline = this.now() + this.settleDeadlineMs
    const run = async () => {
      for (const a of this.inputChain(sub)) {
        if (this.now() > deadline) return false
        try { await runBroadcastWaterfall({ txRelay: base.txRelay, bsvNodeClient: null }, a) } catch (e) { console.error(`[payments] ancestor ${a.txid.slice(0, 16)} broadcast error:`, e && e.message) }
      }
      const r = await strongBroadcast(base, {
        txid: sub.txid,
        rawHex: sub.rawHex,
        upstreamBody: upstreamBodyFor(sub),
        upstreamContentType: 'application/octet-stream'
      }, { pollAttempts: this.pollAttempts, pollIntervalMs: this.pollIntervalMs })
      info.arcStatus = r.arcStatus || null
      info.refused = !!r.refused
      return r.accepted
    }
    let timer
    const limit = new Promise(resolve => { timer = setTimeout(() => resolve(false), this.settleDeadlineMs) })
    try { return await Promise.race([run(), limit]) } finally { clearTimeout(timer) }
  }

  /**
   * Steps 6 to 10 for an inspected payment.
   * @param {object} p
   * @param {'brc121'|'brc105'} p.scheme
   * @param {object} p.checked  result of inspect()
   * @param {number} p.vout
   * @param {string} p.sender
   * @param {string} p.derivationPrefix
   * @param {string} p.derivationSuffix
   * @param {string} p.routeKey
   * @param {number} p.price
   * @param {string|null} p.userTxid  the transaction the request is about (grace marker)
   * @param {string[]|null} p.userTxids  every txid of the submission the request carries (grace covers only a subset of them)
   */
  async settle (p) {
    const { sub, satoshis } = p.checked
    const txid = sub.txid
    if (this._inflight.has(txid)) return this._fail(402, 'already_used')
    if (this._inflight.size >= MAX_CONCURRENT) return this._fail(503, 'too_many_verifications')
    this._inflight.add(txid)
    let claimed = false
    let broadcastDone = false
    let outpoints = []
    const release = () => this.store.releasePayment(txid, outpoints).catch(err => {
      console.error(`[payments] could not release the claim for ${txid}:`, err && err.message)
    })
    try {
      // A replay of an already paid transaction is refused before the costly verification.
      if (await this.store.hasReceipt(txid)) return this._fail(402, 'already_used')
      // Signatures first: an unsigned fake never claims a coin. (_inflight already stops a second
      // verification of the same txid; the txid claim and the outpoint claims are then taken together.)
      const v = await this.validate(sub)
      if (!v.ok) return this._fail(v.status || 402, v.error)

      outpoints = parseTx(sub.rawHex).inputs.map(i => ({ prevTxid: i.prevTxid, prevVout: i.prevVout }))
      const claim = await this.store.claimPayment(txid, { routeKey: p.routeKey, price: p.price, createdAt: this.now() }, outpoints)
      if (!claim.ok) return this._fail(402, claim.reason === 'outpoint' ? 'input_already_claimed' : 'already_used')
      claimed = true
      await this.crashPoint('claim')

      const put = await this.store.putReceiveRecord({
        txid,
        vout: p.vout,
        scheme: p.scheme,
        satoshis,
        senderIdentityKey: p.sender,
        derivationPrefix: p.derivationPrefix,
        derivationSuffix: p.derivationSuffix,
        routeKey: p.routeKey,
        rawHex: sub.rawHex,
        state: 'verified',
        outcome: null,
        httpStatus: null,
        createdAt: this.now(),
        sweptTxid: null,
        arcStatus: null
      })
      if (!put.ok) { await release(); claimed = false; return this._fail(402, 'already_used') } // the record is in a sweep (or swept, or dead): never overwritten
      await this.crashPoint('record')

      const info = {}
      const accepted = await this.broadcast(sub, info)
      broadcastDone = accepted
      await this.crashPoint('broadcast')

      if (!accepted) {
        await this.store.updateReceiveRecord(txid, p.vout, { state: 'not-broadcast', outcome: 'not-broadcast', httpStatus: 402, arcStatus: info.arcStatus || null })
        await release()
        claimed = false
        return this._fail(402, 'payment_not_accepted')
      }

      const receipt = {
        txid,
        scheme: p.scheme,
        satoshisRequired: String(p.price),
        satoshisPaid: String(satoshis),
        matchedVouts: [p.vout],
        endpointKey: p.routeKey,
        createdAt: this.now(),
        confirmed: false,
        confirmedHeight: null
      }
      await this.store.finalizeBrcPayment({
        txid,
        vout: p.vout,
        receipt,
        recordPatch: { state: 'accepted', outcome: 'paid', httpStatus: null },
        attempt: p.userTxid ? { routeKey: p.routeKey, txid: p.userTxid, paidAt: this.now(), scheme: p.scheme, txids: p.userTxids || [p.userTxid] } : null
      })
      claimed = false
      await this.crashPoint('finalize')
      return { ok: true, receipt, brc: { scheme: p.scheme, txid, vout: p.vout }, headers: { 'x-bsv-payment-satoshis-paid': String(satoshis) } }
    } catch (err) {
      if (err && err.simulatedCrash) throw err // a dead process runs no cleanup
      console.error(`[payments] unexpected error for ${txid}:`, err && err.message)
      // Before the broadcast the claim can go back. After it, keep the claim: the transaction is on
      // the network and must not be accepted again.
      if (claimed && !broadcastDone) await release()
      return this._fail(500, 'internal_error')
    } finally {
      this._inflight.delete(txid)
    }
  }

  /** BRC-121, steps 1 to 10. */
  async verifyBrc121 (req, { routeKey, price, userTxid = null, userTxids = null }) {
    const h = this.readBrc121(req)
    if (h.error) return this._fail(402, h.error)
    const checked = this.inspect({ ...h, price })
    if (h.stale && checked.error) return this._fail(402, 'time_out_of_window')
    if (checked.error) return this._fail(402, checked.error)
    if (h.stale) {
      // Outside the 30 s window: only the same transaction, with the same derivation, whose record
      // says it was not accepted (weak or unknown result), may be presented again, and it pays nothing new.
      const rec = await this.store.getReceiveRecord(checked.sub.txid, h.vout)
      const again = rec && rec.state === 'not-broadcast' && rec.derivationPrefix === h.derivationPrefix && rec.derivationSuffix === h.derivationSuffix
      if (!again) return this._fail(402, 'time_out_of_window')
    }
    return this.settle({
      scheme: 'brc121',
      checked,
      vout: h.vout,
      sender: h.sender,
      derivationPrefix: h.derivationPrefix,
      derivationSuffix: h.derivationSuffix,
      routeKey,
      price,
      userTxid,
      userTxids
    })
  }

  /** A fresh BRC-105 derivation prefix the bridge can later recognise as its own. */
  async newPrefix () { return createNonce(this.identity.wallet) }

  /**
   * BRC-105. Only for a request that passed BRC-104 (req._identityKey).
   * Malformed x-bsv-payment: 400. Not issued by this bridge, reused, short, replayed: 402.
   */
  async verifyBrc105 (req, { routeKey, price, userTxid = null, userTxids = null }) {
    const idKey = req._identityKey
    if (!idKey) return this._fail(402, 'brc104_required')
    if (headerCount(req, 'x-bsv-payment') !== 1) return this._fail(400, 'invalid_payment_header')
    let j
    try { j = JSON.parse(String(req.headers['x-bsv-payment'])) } catch { return this._fail(400, 'invalid_payment_header') }
    if (!j || typeof j !== 'object' || Array.isArray(j)) return this._fail(400, 'invalid_payment_header')
    const { derivationPrefix, derivationSuffix, transaction } = j
    for (const s of [derivationPrefix, derivationSuffix]) {
      if (typeof s !== 'string' || s.length === 0 || s.length > 128 || !B64.test(s)) return this._fail(400, 'invalid_payment_header')
    }
    if (typeof transaction !== 'string' || !B64.test(transaction) || transaction.length > b64Len(this.maxBeefBytes)) return this._fail(400, 'invalid_payment_header')
    const bytes = Buffer.from(transaction, 'base64')
    if (bytes.length === 0 || bytes.length > this.maxBeefBytes) return this._fail(400, 'invalid_payment_header')

    let issued = false
    try { issued = await verifyNonce(derivationPrefix, this.identity.wallet) } catch { issued = false }
    if (!issued) return this._fail(402, 'prefix_not_issued')

    const checked = this.inspect({ bytes, vout: 0, derivationPrefix, derivationSuffix, sender: idKey, price })
    if (checked.error) return this._fail(402, checked.error)

    // The prefix is burnt as soon as a payment that fits it is presented: a second use is refused
    // whatever happens next, and the 402 that follows a failure carries a new prefix.
    const pre = await this.store.claimPrefix(derivationPrefix, { identityKey: idKey, txid: checked.sub.txid })
    if (!pre.ok) {
      // Burnt by this very transaction, whose record says it was not accepted: present it again.
      const was = await this.store.getPrefixClaim(derivationPrefix)
      const rec = was && was.txid === checked.sub.txid && was.identityKey === idKey ? await this.store.getReceiveRecord(checked.sub.txid, 0) : null
      if (!(rec && rec.state === 'not-broadcast')) return this._fail(402, 'prefix_used')
    }

    return this.settle({
      scheme: 'brc105',
      checked,
      vout: 0,
      sender: idKey,
      derivationPrefix,
      derivationSuffix,
      routeKey,
      price,
      userTxid,
      userTxids
    })
  }
}

/** Headers of a 402 offer. @param {{ identityKey: string, price: number, brc121?: boolean, prefix?: string|null }} o */
export function offerHeaders ({ identityKey, price, brc121 = true, prefix = null }) {
  const h = {}
  if (brc121) {
    h['x-bsv-sats'] = String(price)
    h['x-bsv-server'] = identityKey
  }
  if (prefix) {
    h['x-bsv-payment-version'] = '1.0'
    h['x-bsv-payment-satoshis-required'] = String(price)
    h['x-bsv-auth-identity-key'] = identityKey
    h['x-bsv-payment-derivation-prefix'] = prefix
  }
  return h
}

