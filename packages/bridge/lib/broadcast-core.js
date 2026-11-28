/**
 * The broadcast waterfall shared by POST /broadcast, POST /api/broadcast and the ARC-shaped
 * routes: mesh relay, then BSV P2P (wait for a node to ask for the tx), then the upstream ARC,
 * then WhatsOnChain, then gossip our confirmation to the mesh. Moved out of status-server.js
 * without changing what it does.
 */

// ARC returns HTTP 200 + a txid all through its lifecycle — including QUEUED/RECEIVED/STORED (not on
// the network yet) and ANNOUNCED_TO_NETWORK/REQUESTED_BY_NETWORK (ARC sent an INV / a node asked for
// it, but no node has actually taken the tx). res.ok is NOT acceptance. Count a broadcast as relayed
// only once a node actually has the tx: SENT_TO_NETWORK (sent to >=1 node), ACCEPTED_BY_NETWORK,
// SEEN_ON_NETWORK, or MINED. ARC is only a fallback here (P2P/our node first, WhatsOnChain after), so
// being strict is free — a merely-announced tx falls through to the next path instead of being
// falsely marked sent.
export const ARC_NETWORK_STATUSES = new Set(['SENT_TO_NETWORK', 'ACCEPTED_BY_NETWORK', 'SEEN_ON_NETWORK', 'MINED'])

// True only if ARC's body reports a real network status (never on res.ok alone — STORED leaks through).
export async function arcRelayed (arcRes) {
  if (!arcRes || !arcRes.ok) return false
  const d = await arcRes.json().catch(() => null)
  return !!(d && ARC_NETWORK_STATUSES.has(d.txStatus))
}

/**
 * Upstream endpoints. Defaults are today's mainnet values. Configure with config.upstream:
 *   { network: 'main'|'test'|'regtest', arcBaseUrl, wocBaseUrl }
 * A regtest (or test) run has no public ARC: set arcBaseUrl to a local ARC-shaped endpoint, and
 * leave wocBaseUrl unset to turn WhatsOnChain off. Call configureUpstream(config) once at start.
 */
export const DEFAULT_ARC_BASE = 'https://arc.gorillapool.io'
export const NETWORKS = ['main', 'test', 'regtest']
const trimUrl = (u) => String(u).replace(/\/+$/, '')
let upstream = { network: 'main', arcBaseUrl: DEFAULT_ARC_BASE, wocBaseUrl: 'https://api.whatsonchain.com/v1/bsv/main' }

/** Loopback, private, link-local or otherwise non-public host (IPv4/IPv6 literals, localhost, .local, .onion not included). */
export function isNonPublicHost (host) {
  const h = String(host).toLowerCase().replace(/^\[|\]$/g, '')
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/)
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])]
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)
  }
  if (h.includes(':')) {
    if (h === '::' || h === '::1') return true
    if (/^f[cd]/.test(h) || /^fe[89ab]/.test(h)) return true
    const v4 = h.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/)
    if (v4) return isNonPublicHost(v4[1])
    const hex = h.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/) // how WHATWG URL prints a mapped address
    if (hex) { const a = parseInt(hex[1], 16); const b = parseInt(hex[2], 16); return isNonPublicHost(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`) }
  }
  return false
}

export function resolveUpstream (config = {}) {
  const u = (config && config.upstream) || {}
  const network = u.network === undefined ? 'main' : u.network
  if (!NETWORKS.includes(network)) throw new Error(`config.upstream.network must be one of ${NETWORKS.join(', ')}`)
  for (const k of ['arcBaseUrl', 'wocBaseUrl']) {
    if (u[k] !== undefined && u[k] !== null && (typeof u[k] !== 'string' || !/^https?:\/\//.test(u[k]))) throw new Error(`config.upstream.${k} must be an http(s) URL`)
  }
  if (network === 'main' && u.allowInsecure !== true) {
    for (const k of ['arcBaseUrl', 'wocBaseUrl']) {
      if (!u[k]) continue
      const url = new URL(u[k])
      if (url.protocol !== 'https:') throw new Error(`config.upstream.${k} must be https on network main (set upstream.allowInsecure: true only for a test)`)
      if (isNonPublicHost(url.hostname)) throw new Error(`config.upstream.${k} points at a loopback, private or link-local host on network main (set upstream.allowInsecure: true only for a test)`)
    }
  }
  const arcBaseUrl = u.arcBaseUrl ? trimUrl(u.arcBaseUrl) : (network === 'main' ? DEFAULT_ARC_BASE : null)
  let wocBaseUrl = null
  if (u.wocBaseUrl) wocBaseUrl = trimUrl(u.wocBaseUrl)
  else if (network === 'main') wocBaseUrl = 'https://api.whatsonchain.com/v1/bsv/main'
  else if (network === 'test') wocBaseUrl = 'https://api.whatsonchain.com/v1/bsv/test'
  return { network, arcBaseUrl, wocBaseUrl, allowInsecure: u.allowInsecure === true }
}
export function configureUpstream (config) { upstream = resolveUpstream(config); return upstream }
export const getUpstream = () => upstream

/** ARC answers that say the transaction conflicts with, or was refused by, the network. */
export const DEAD_ARC_STATUSES = new Set(['REJECTED', 'DOUBLE_SPEND_ATTEMPTED'])

/*
 * ARC's HTTP error codes, as recalled from ARC's error list (the reviewer and builder worked from memory).
 * TODO: confirm every line against ARC's published spec/OpenAPI before mainnet. Errs toward refusing:
 *   409 generic error / conflict                       460 transaction not in extended format
 *   461 malformed transaction                          462 invalid inputs
 *   463 malformed (policy / consensus parse)           464 invalid outputs
 *   465 fee too low                                    466 conflicting transaction (double spend)
 *   467 failed to compute merkle roots (ARC side)      468 failed to compute merkle roots / no BUMP (ARC side)
 *   469 invalid transaction (script / consensus)       471 input frozen (policy)
 *   472 input frozen (consensus)                       473 cumulative fee too low
 * 460, 467 and 468 are format or ARC-side problems rather than a verdict on the transaction; they
 * are in the final set anyway, because wrongly refusing costs availability and wrongly accepting costs money.
 */
const ARC_REFUSAL_HTTP = new Set([409, 460, 461, 462, 463, 464, 465, 466, 467, 468, 469, 471, 472, 473])

/** ARC / node / WhatsOnChain "already known" phrasings: a duplicate broadcast is a success, not a failure. */
export const TX_ALREADY_KNOWN_RE = /transaction already in the (mempool|block ?chain)|already in the (mempool|block ?chain)|txn-already-in-mempool|txn-already-known/i

/**
 * Read ARC's answer to a broadcast once. network: a real network status, or null. refusal: a
 * definite no (a DEAD status in the body, or ARC's own error codes HTTP 409 / 460-469), or null.
 */
export async function arcPostOutcome (arcRes, txid = null, { lenientDuplicate = false } = {}) {
  if (!arcRes) return { network: null, refusal: null }
  const d = await arcRes.json().catch(() => null)
  const st = d && typeof d.txStatus === 'string' ? d.txStatus : null
  // A definite no always wins over a duplicate message.
  if (st && DEAD_ARC_STATUSES.has(st)) return { network: null, refusal: st }
  // A duplicate ("already in the mempool / blockchain") says ARC has seen this txid; it does not say the transaction is valid
  // (it can also be held as an orphan). So it is a WEAK answer: SENT_TO_NETWORK, flagged duplicate. strongBroadcast then needs a
  // strong GET /v1/tx status for this txid before it accepts a payment. Only known response fields are matched, and a body that
  // names a different txid is not about this transaction.
  const isDuplicate = () => {
    if (!d || typeof d !== 'object') return false
    if (typeof d.txid === 'string' && txid && d.txid.toLowerCase() !== String(txid).toLowerCase()) return false
    return [d.txStatus, d.extraInfo, d.title, d.detail, d.message].some(f => typeof f === 'string' && TX_ALREADY_KNOWN_RE.test(f))
  }
  // The operator broadcast route (lenient) counts a duplicate before ARC's HTTP error codes: no false 502 that makes a client rebuild on the same inputs.
  if (lenientDuplicate && isDuplicate()) return { network: 'SENT_TO_NETWORK', refusal: null, duplicate: true }
  if (ARC_REFUSAL_HTTP.has(arcRes.status)) return { network: null, refusal: st || `HTTP_${arcRes.status}` }
  if (arcRes.ok && st && ARC_NETWORK_STATUSES.has(st)) return { network: st, refusal: null }
  if (isDuplicate()) return { network: 'SENT_TO_NETWORK', refusal: null, duplicate: true }
  return { network: null, refusal: null }
}

/**
 * @param {object} ctx
 * @param {object|null} ctx.txRelay
 * @param {object|null} ctx.bsvNodeClient
 * @param {object} job
 * @param {string} job.txid
 * @param {string} job.rawHex
 * @param {Buffer} [job.upstreamBody] bytes handed to the upstream ARC (default: the raw tx)
 * @param {string} [job.upstreamContentType]
 * @param {boolean} [job.arcRefusalFinal] a definite ARC refusal ends the waterfall (no WhatsOnChain); strongBroadcast sets it
 * @param {boolean} [job.deferConfirm] do not tell the mesh "confirmed" here (strongBroadcast does after acceptance)
 * @returns {Promise<{ confirmed: boolean, source: string|null, relayPeers: number, arcStatus: string|null, refused?: boolean }>}
 */
export async function runBroadcastWaterfall (ctx, job) {
  const { txRelay, bsvNodeClient } = ctx
  const { txid, rawHex } = job
  const upstream = getUpstream()
  const buf = Buffer.from(rawHex, 'hex')

  // Relay to other bridges (background, not a miner path)
  const relayPeers = txRelay ? txRelay.broadcastTx(txid, rawHex) : 0

  let confirmed = false
  let source = null
  let arcStatus = null
  let refused = false
  let wocDuplicate = false

  // 1. P2P broadcast — wait for a BSV node to request the tx via getdata
  if (bsvNodeClient && bsvNodeClient.connectedCount > 0) {
    try {
      await bsvNodeClient.broadcastTxAndWait(rawHex, 10000)
      confirmed = true
      source = 'p2p'
    } catch (e) {
      console.error('[broadcast] P2P failed:', txid.slice(0, 16), e.message)
    }
  }

  // 2. ARC fallback — submit to GorillaPool miner, wait for response
  if (!confirmed && upstream.arcBaseUrl) {
    try {
      const arcRes = await fetchImpl(`${upstream.arcBaseUrl}/v1/tx`, {
        method: 'POST',
        headers: { 'Content-Type': job.upstreamContentType || 'application/octet-stream' },
        body: job.upstreamBody || buf,
        signal: AbortSignal.timeout(10000)
      })
      const out = await arcPostOutcome(arcRes, txid, { lenientDuplicate: !job.arcRefusalFinal })
      arcStatus = out.network || out.refusal
      if (out.network) {
        confirmed = true
        source = 'arc'
      } else if (out.refusal && job.arcRefusalFinal) {
        refused = true // a definite no from ARC is final: never ask WhatsOnChain
        console.error('[broadcast] ARC refused:', txid.slice(0, 16), out.refusal)
      } else {
        console.error('[broadcast] ARC not relayed (STORED/unknown):', txid.slice(0, 16), arcRes.status)
      }
    } catch (e) {
      console.error('[broadcast] ARC failed:', txid.slice(0, 16), e.message)
    }
  }

  // 3. WoC fallback — last resort
  if (!confirmed && !refused && upstream.wocBaseUrl) {
    try {
      const wocRes = await fetchImpl(`${upstream.wocBaseUrl}/tx/raw`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ txhex: rawHex }),
        signal: AbortSignal.timeout(10000)
      })
      if (wocRes.ok) {
        confirmed = true
        source = 'woc'
      } else {
        const wocErr = await wocRes.text().catch(() => '')
        if (TX_ALREADY_KNOWN_RE.test(wocErr)) { confirmed = true; source = 'woc'; wocDuplicate = true } // duplicate: weak for payments (see strongBroadcast)
        else console.error('[broadcast] WoC rejected:', txid.slice(0, 16), wocRes.status, wocErr.slice(0, 200))
      }
    } catch (e) {
      console.error('[broadcast] WoC failed:', txid.slice(0, 16), e.message)
    }
  }

  // Gossip our confirmation to the federation mesh
  if (confirmed && txRelay && !job.deferConfirm) {
    const bsvPeers = bsvNodeClient ? bsvNodeClient.connectedCount : 0
    txRelay.confirmTx(txid, source, bsvPeers)
  }

  return { confirmed, source, relayPeers, arcStatus, refused, wocDuplicate }
}

/**
 * Map a waterfall result to an ARC txStatus.
 * @param {{ source: string|null, arcStatus: string|null }} result
 * @param {{ seenOnNetwork?: boolean, mined?: boolean }} [extra]
 */
export function mapTxStatus (result, extra = {}) {
  if (extra.mined) return 'MINED'
  if (extra.seenOnNetwork) return 'SEEN_ON_NETWORK'
  if (result.source === 'p2p') return 'SENT_TO_NETWORK'
  if (result.source === 'arc') return result.arcStatus || 'SENT_TO_NETWORK'
  if (result.source === 'woc') return 'ACCEPTED_BY_NETWORK'
  return null
}

export const STRONG_ARC_STATUSES = new Set(['ACCEPTED_BY_NETWORK', 'SEEN_ON_NETWORK', 'MINED'])
const sleepMs = (ms) => new Promise(resolve => setTimeout(resolve, ms))

/**
 * Ask the upstream ARC for the status of a transaction. @returns {Promise<string|null>} txStatus or null
 */
export async function arcTxStatus (txid, timeoutMs = 5000) {
  try {
    const base = getUpstream().arcBaseUrl
    if (!base) return null
    const res = await fetchImpl(`${base}/v1/tx/${txid}`, { signal: AbortSignal.timeout(timeoutMs) })
    if (!res || !res.ok) return null
    const d = await res.json().catch(() => null)
    return d && typeof d.txStatus === 'string' ? d.txStatus : null
  } catch { return null }
}

/**
 * Is the transaction known to be on the network? 'alive' (strong ARC status), 'dead' (ARC says it was
 * rejected or is a double spend attempt) or 'unknown'. WhatsOnChain is asked when ARC cannot say.
 */
export async function networkLiveness (txid) {
  const st = await arcTxStatus(txid)
  if (st && STRONG_ARC_STATUSES.has(st)) return 'alive'
  if (st && DEAD_ARC_STATUSES.has(st)) return 'dead'
  const woc = getUpstream().wocBaseUrl
  if (woc) {
    try {
      const res = await fetchImpl(`${woc}/tx/hash/${txid}`, { signal: AbortSignal.timeout(5000) })
      if (res && res.ok) return 'alive'
    } catch { /* unknown */ }
  }
  return 'unknown'
}

/**
 * Broadcast under the strong acceptance rule: only an upstream ARC status of ACCEPTED_BY_NETWORK,
 * SEEN_ON_NETWORK or MINED, or a WhatsOnChain 200, counts. A P2P getdata or inv request never does
 * (a node asks for the bytes of any txid it has not seen, before it validates anything). P2P may still
 * run, for propagation only, and its result is ignored. A weak ARC answer (SENT_TO_NETWORK) is followed
 * by a short status poll before the transaction is called not accepted.
 *
 * @param {{ txRelay: object|null, bsvNodeClient: object|null }} ctx
 * @param {{ txid: string, rawHex: string, upstreamBody?: Buffer, upstreamContentType?: string }} job
 * @param {{ pollAttempts?: number, pollIntervalMs?: number }} [opts]
 * @returns {Promise<{ accepted: boolean, source: string|null, arcStatus: string|null }>}
 */
export async function strongBroadcast (ctx, job, opts = {}) {
  const attempts = Number.isInteger(opts.pollAttempts) && opts.pollAttempts >= 0 ? opts.pollAttempts : 5
  const interval = Number.isFinite(opts.pollIntervalMs) && opts.pollIntervalMs >= 0 ? opts.pollIntervalMs : 1000
  const { bsvNodeClient } = ctx
  if (bsvNodeClient && bsvNodeClient.connectedCount > 0) {
    bsvNodeClient.broadcastTxAndWait(job.rawHex, 10000).catch(() => {}) // propagation only
  }
  const r = await runBroadcastWaterfall({ txRelay: ctx.txRelay, bsvNodeClient: null }, { ...job, arcRefusalFinal: true, deferConfirm: true })
  // The mesh hears "confirmed" only after acceptance under the strong rule.
  const accept = (source, arcStatus) => {
    if (ctx.txRelay) ctx.txRelay.confirmTx(job.txid, source, bsvNodeClient ? bsvNodeClient.connectedCount : 0)
    return { accepted: true, source, arcStatus }
  }
  if (r.refused) return { accepted: false, source: null, arcStatus: r.arcStatus, refused: true }
  if (!r.confirmed) return { accepted: false, source: null, arcStatus: r.arcStatus }
  if (r.source === 'woc' && r.wocDuplicate) {
    // "Already known" can also mean queued or held as an orphan: accept only if the network really has it (ARC strong status or WhatsOnChain mempool/mined).
    if (await networkLiveness(job.txid) === 'alive') return accept('woc', null)
    return { accepted: false, source: 'woc', arcStatus: r.arcStatus }
  }
  if (r.source === 'woc') return accept('woc', null)
  if (r.source === 'arc' && STRONG_ARC_STATUSES.has(r.arcStatus)) return accept('arc', r.arcStatus)
  // Weak: SENT_TO_NETWORK. Look again for a few seconds before refusing.
  let last = r.arcStatus
  for (let i = 0; i < attempts; i++) {
    if (interval) await sleepMs(interval)
    const st = await arcTxStatus(job.txid)
    if (st) last = st
    if (st && STRONG_ARC_STATUSES.has(st)) return accept('arc', st)
    if (st && DEAD_ARC_STATUSES.has(st)) break
  }
  return { accepted: false, source: r.source, arcStatus: last }
}

// The HTTP route for the upstream ARC / WhatsOnChain calls. The status server points it at its provider route
// (Tor-only on a hidden-origin path). Default: the global fetch, resolved at call time (so a process-wide Tor fetch applies).
let fetchImpl = (u, i) => fetch(u, i)
export function configureFetch (fn) { fetchImpl = typeof fn === 'function' ? fn : (u, i) => fetch(u, i) }

/**
 * Transaction JSON from the configured WhatsOnChain (the x402 gate's lookup of a proof txid).
 * Throws an error carrying httpStatus (503 when no WhatsOnChain is configured, nothing is contacted).
 */
export async function wocFetchTx (txid, opts = {}) {
  const base = getUpstream().wocBaseUrl
  if (!base) { const e = new Error('no WhatsOnChain configured for this network'); e.httpStatus = 503; throw e }
  const resp = await fetchImpl(`${base}/tx/${txid}`, { signal: opts.signal || AbortSignal.timeout(5000) })
  if (!resp.ok) { const e = new Error(`WoC ${resp.status}`); e.httpStatus = resp.status; throw e }
  return await resp.json()
}
