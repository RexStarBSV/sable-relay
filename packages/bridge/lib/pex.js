/**
 * pex.js — pure helpers for peer exchange (PEX, protocol v1.1).
 *
 * Kept dependency-free and pure so they're unit-testable; cli.js wires them to
 * PeerManager / gossip. PEX is strictly v1.1+ (negotiated) — canonical v1.0 fleet peers
 * never participate.
 */

export const PEX_MAX = 32
export const GET_PEERS_MIN_INTERVAL_MS = 10000 // rate-limit inbound get_peers per peer

/** A connection is PEX-capable if it negotiated a protocol version above 1.0. */
export function peerSupportsPex (conn) {
  return !!(conn && conn.protocolVersion && conn.protocolVersion !== '1.0')
}

/**
 * Build the reconnect-pointer list to share over the gossip line.
 * @param {Iterable<[string, object]>} peerEntries — [pubkeyHex, conn] pairs (e.g. peerManager.peers)
 * @param {object} [o]
 * @param {(pk:string)=>number|null} [o.getLastSeen]
 * @param {(pk:string)=>number|null} [o.getScore]
 * @param {number} [o.max=PEX_MAX]
 * @returns {Array<{pubkeyHex,endpoint,version,lastSeen,score}>}
 */
export function buildPeerList (peerEntries, { getLastSeen, getScore, max = PEX_MAX } = {}) {
  const out = []
  for (const [pubkeyHex, conn] of peerEntries) {
    if (conn && conn.endpoint && (conn.connected || conn.readyState === 1)) {
      out.push({
        pubkeyHex,
        endpoint: conn.endpoint,
        version: conn.protocolVersion || null,
        lastSeen: getLastSeen ? getLastSeen(pubkeyHex) : null,
        score: getScore ? getScore(pubkeyHex) : null
      })
    }
    if (out.length >= max) break
  }
  return out
}

/** Sort reconnect pointers best-first: highest score, then most recently seen. */
export function rankReconnectPointers (peers) {
  return [...(peers || [])].sort(
    (a, b) => (b?.score ?? 0) - (a?.score ?? 0) || (b?.lastSeen ?? 0) - (a?.lastSeen ?? 0)
  )
}

/**
 * From a received peers list, select dialable targets (best-first), excluding self, already-known,
 * malformed, and (if isPublic given) non-public endpoints.
 * @param {Array} peers
 * @param {object} o
 * @param {string} o.selfPubkey
 * @param {(pk:string)=>boolean} [o.hasPeer]
 * @param {(ep:string)=>boolean} [o.isPublic]
 * @param {number} [o.max=PEX_MAX]
 * @returns {Array<{pubkeyHex,endpoint}>}
 */
export function selectDialTargets (peers, { selfPubkey, hasPeer, isPublic, max = PEX_MAX } = {}) {
  const out = []
  for (const p of rankReconnectPointers(peers).slice(0, max)) {
    if (!p || !p.endpoint || !p.pubkeyHex) continue
    if (p.pubkeyHex === selfPubkey) continue
    if (hasPeer && hasPeer(p.pubkeyHex)) continue
    if (isPublic && !isPublic(p.endpoint)) continue
    out.push({ pubkeyHex: p.pubkeyHex, endpoint: p.endpoint })
  }
  return out
}
