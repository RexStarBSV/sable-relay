/**
 * Anonymous (restricted listener) views of /status and /discover.
 *
 * Built from an explicit allowlist: a field that is not named here is not sent, so a field added to the
 * full status later never leaks through an onion or a front by accident. Left out on purpose: the direct
 * BSV P2P peer list, the Teranode connected/bootstrap addresses and dial errors, the operator's label,
 * the machine facts (memory, cpu, os, node version, host uptime) and the process uptime.
 * The full status server is unchanged.
 */

/** Keep only the listed keys of a plain object; a spec value of an array/object descends. */
function pick (obj, spec) {
  if (!obj || typeof obj !== 'object') return obj ?? null
  const out = {}
  for (const [k, sub] of Object.entries(spec)) {
    if (!(k in obj)) continue
    out[k] = sub === true ? obj[k] : pick(obj[k], sub)
  }
  return out
}

const STATUS_SPEC = {
  bridge: {
    version: true,
    pubkeyHex: true,
    meshId: true,
    endpoint: true,
    endpoints: true,
    beacon: { registered: true, registrationTxid: true, onChainEndpoint: true, broadcasting: true, lastAnnounceAt: true, reach: true, checkedAt: true }
  },
  headers: { bestHeight: true, bestHash: true, count: true },
  txs: { mempool: true, known: true, seen: true },
  bsvNode: { enabled: true, connected: true, peers: true, height: true },
  // Only the kind of source, whether it is stale and its age: no peer ids, no counts of voices, no provider details.
  headerSource: { source: true, stale: true, ageSeconds: true },
  chain: { height: true, hash: true, lastBlockAt: true },
  teranode: { enabled: true, connected: true, peers: true, feeRateSatPerByte: true, blocks: true, subtrees: true, rejected: true }
}

/** @param {object} status the full getStatus() result */
export function anonymousStatus (status) {
  const out = pick(status, STATUS_SPEC)
  // Counts only. The shape stays the same so a reader that expects peers.list still works.
  out.peers = { connected: status.peers ? status.peers.connected : 0, list: [] }
  return out
}

const DISCOVER_ENTRY_SPEC = { pubkeyHex: true, endpoint: true, endpoints: true, meshId: true, statusUrl: true }

/** @param {{count:number,bridges:object[]}} doc the full buildDiscover() result */
export function anonymousDiscover (doc) {
  const bridges = (doc.bridges || []).map(b => pick(b, DISCOVER_ENTRY_SPEC))
  return { count: bridges.length, bridges }
}
