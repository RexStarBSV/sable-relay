import { MerklePath } from '@bsv/sdk'
import { proofToMerklePath, pairHash } from './merkle-formats.js'

const HEX64 = /^[0-9a-f]{64}$/
const MAX_DEPTH = 40

/**
 * Trustless inclusion check. The merkle root is computed from the supplied path and the txid, then compared
 * with the merkle root of a header THIS node validated itself (proof of work, link, difficulty). The source of
 * the proof (provider or mesh peer) is never trusted: a proof only passes if it hashes to the validated root.
 * @returns {Promise<true|false|null>} true: provably in the validated block; false: the proof does not match
 *   the validated header (or is malformed); null: this node has not validated that height, so it cannot say.
 */
export async function verifyTxInBlock (merklePath, txid, height, chainTracker) {
  if (typeof txid !== 'string' || !HEX64.test(txid.toLowerCase())) return false
  if (!Number.isInteger(height) || height <= 0) return false
  let header
  try { header = await chainTracker.headerAt(height) } catch { return null }
  if (!header || typeof header.merkleRoot !== 'string') return null
  let computed
  try { computed = String(merklePath.computeRoot(txid.toLowerCase())).toLowerCase() } catch { return false }
  return computed === header.merkleRoot.toLowerCase()
}

/** Shape check for a stored/wire proof { nodes, index }. */
export function isValidProofShape (p) {
  return !!p && typeof p === 'object' && Array.isArray(p.nodes) && p.nodes.length <= MAX_DEPTH &&
    p.nodes.every(n => typeof n === 'string' && HEX64.test(n)) &&
    Number.isInteger(p.index) && p.index >= 0 && p.index < 2 ** 32 &&
    (p.nodes.length > 0 || p.index === 0)
}

/** Build a MerklePath from a { nodes, index } proof; null if malformed. */
export function merklePathFromProof (txid, height, proof) {
  if (!isValidProofShape(proof)) return null
  try { return proofToMerklePath(txid, height, proof) } catch { return null }
}

/**
 * Convert a junglebus /v1/transaction/proof response ({ blockHeight, path:[[{offset,hash|duplicate,txid?}]] },
 * a BUMP) into the bridge's { nodes, index } form (siblings leaf to root, display order). The txid leaf is the
 * level-0 leaf whose hash equals txid. Returns null when it cannot be mapped; nothing here is trusted until
 * verifyTxInBlock passes on the result.
 */
export function junglebusProofToProof (j, txid) {
  try {
    if (!j || typeof j !== 'object') return null
    let path = j.path
    if (typeof j.bump === 'string' || typeof j === 'string') {
      path = MerklePath.fromHex(typeof j === 'string' ? j : j.bump).path
    }
    if (!Array.isArray(path) || path.length === 0 || path.length > MAX_DEPTH) return null
    const lvl0 = path[0]
    if (!Array.isArray(lvl0)) return null
    const own = lvl0.find(l => l && typeof l.hash === 'string' && l.hash.toLowerCase() === txid)
    if (!own || !Number.isInteger(own.offset) || own.offset < 0) return null
    const index = own.offset
    if (path.length === 1 && lvl0.length === 1) return index === 0 ? { nodes: [], index: 0 } : null
    const nodes = []
    let working = txid
    for (let h = 0; h < path.length; h++) {
      const want = Math.floor(index / 2 ** h) ^ 1
      const leaf = (path[h] || []).find(l => l && l.offset === want)
      if (!leaf) return null
      let sib
      if (leaf.duplicate) sib = working // duplicated last node: sibling equals the running hash
      else {
        if (typeof leaf.hash !== 'string' || !HEX64.test(leaf.hash.toLowerCase())) return null
        sib = leaf.hash.toLowerCase()
      }
      nodes.push(sib)
      const isLeft = Math.floor(index / 2 ** h) % 2 === 0
      working = isLeft ? pairHash(working, sib) : pairHash(sib, working)
    }
    return { nodes, index }
  } catch { return null }
}
