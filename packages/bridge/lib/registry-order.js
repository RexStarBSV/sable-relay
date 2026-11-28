/**
 * Registry order: which on-chain record is the current one for a key.
 *
 * The scan sources give records in different orders (store key order, indexer order, sorted by
 * height), so "the last one read wins" is not the same as "the latest wins". Here the record
 * with the highest `timestamp` wins, for register and deregister alike, whatever the read order.
 * Ties go to the higher block height when known, then to the txid string, so the result is the
 * same for every shuffle of the same history.
 */

function recordTimestamp (entry) {
  const t = Number(entry && entry.timestamp)
  return Number.isFinite(t) && t > 0 ? t : 0
}

/** @returns {number} >0 when record a is newer than record b */
export function compareRecords (a, b) {
  const ta = recordTimestamp(a.entry)
  const tb = recordTimestamp(b.entry)
  if (ta !== tb) return ta - tb
  const ha = Number.isFinite(a.height) ? a.height : -1
  const hb = Number.isFinite(b.height) ? b.height : -1
  if (ha !== hb) return ha - hb
  return String(a.txid) < String(b.txid) ? -1 : String(a.txid) > String(b.txid) ? 1 : 0
}

/**
 * @param {Array<{ pubHex: string, entry: object, txid: string, height?: number }>} records
 * @returns {Map<string, { pubHex: string, entry: object, txid: string, height?: number }>} latest record per key
 */
export function latestPerKey (records) {
  const latest = new Map()
  for (const r of records) {
    const cur = latest.get(r.pubHex)
    if (!cur || compareRecords(r, cur) > 0) latest.set(r.pubHex, r)
  }
  return latest
}

/** Further endpoints from a record, as a plain string array (the decoder keeps unknown fields). */
export function recordEndpoints (entry) {
  return Array.isArray(entry && entry.endpoints) ? entry.endpoints.filter(e => typeof e === 'string') : []
}
