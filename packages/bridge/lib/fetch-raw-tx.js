// Raw transaction lookup for the registry checks and the fund import. Own store first, then the BSV P2P node,
// then the explorer as a backup.

// At most 30 explorer lookups a minute for live-watcher record checks (a mesh peer can inject beacon-paying txs).
const wocWindow = []
export function wocBudget (now = Date.now()) {
  while (wocWindow.length && now - wocWindow[0] > 60000) wocWindow.shift()
  if (wocWindow.length >= 30) return false
  wocWindow.push(now)
  return true
}

/**
 * @param {string} txid
 * @param {{ store?: object, bsvNode?: object, strict?: boolean, rateLimit?: boolean, fetchImpl?: Function, sleep?: Function }} [o]
 *   strict: a failed explorer lookup (rate limit, 5xx, timeout) throws instead of returning null, so the caller
 *   can tell "could not check" from "no such tx". rateLimit: cap explorer lookups per minute.
 * @returns {Promise<string|null>} hex; null when the tx is definitely absent (or, not strict, unobtainable)
 */
export async function fetchRawTx (txid, { store, bsvNode, strict = false, rateLimit = false, fetchImpl = globalThis.fetch, sleep = (ms) => new Promise(r => setTimeout(r, ms)) } = {}) {
  try {
    if (store && typeof store.getTx === 'function') {
      const local = await store.getTx(txid)
      if (local) return local
    }
  } catch {}
  try {
    if (bsvNode && typeof bsvNode.getTx === 'function') {
      const r = await bsvNode.getTx(txid)
      if (r && r.rawHex) return r.rawHex
    }
  } catch {}

  // Explorer. A 404 is final (null). A 429, a 5xx or a timeout is retried a few times with a growing delay
  // (Retry-After honoured, capped); if it still fails and `strict` is set it throws.
  if (rateLimit && !wocBudget()) {
    if (strict) throw new Error('explorer lookups rate-limited locally')
    return null
  }
  if (strict && !rateLimit) await sleep(100) // throttle record-verification lookups
  let lastErr = null
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const resp = await fetchImpl(`https://api.whatsonchain.com/v1/bsv/main/tx/${txid}/hex`, { signal: AbortSignal.timeout(10000) })
      if (resp.ok) return await resp.text()
      if (resp.status === 404) return null
      lastErr = new Error(`explorer answered ${resp.status}`)
      const ra = Number(resp.headers?.get?.('retry-after'))
      if (attempt < 2) await sleep(Math.min(Number.isFinite(ra) && ra > 0 ? ra * 1000 : 500 * (attempt + 1), 5000))
    } catch (e) {
      lastErr = e
      if (attempt < 2) await sleep(500 * (attempt + 1))
    }
  }
  if (strict) throw lastErr || new Error('explorer lookup failed')
  return null
}
