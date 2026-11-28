import { createHash } from 'node:crypto'
import { MerklePath, Beef, Transaction } from '@bsv/sdk'

/**
 * Convert the bridge's proof ({ nodes, index }, sibling hashes leaf to root, display
 * order) into standard formats: BRC-74 BUMP, BRC-62 BEEF and BRC-95 Atomic BEEF.
 */

const BEEF_V1 = 4022206465 // 0100BEEF

function sha256d (b) {
  return createHash('sha256').update(createHash('sha256').update(b).digest()).digest()
}

export function pairHash (leftDisplay, rightDisplay) {
  const l = Buffer.from(leftDisplay, 'hex').reverse()
  const r = Buffer.from(rightDisplay, 'hex').reverse()
  return Buffer.from(sha256d(Buffer.concat([l, r]))).reverse().toString('hex')
}

/**
 * @param {string} txid display hex
 * @param {number} height block height
 * @param {{ nodes: string[], index: number }} proof
 * @returns {MerklePath}
 */
export function proofToMerklePath (txid, height, proof) {
  const { nodes, index } = proof
  if (!Array.isArray(nodes) || !Number.isInteger(index) || index < 0) throw new Error('invalid proof')
  if (nodes.length === 0) {
    if (index !== 0) throw new Error('invalid proof')
    return MerklePath.fromCoinbaseTxidAndHeight(txid, height)
  }
  const path = []
  let working = txid
  for (let h = 0; h < nodes.length; h++) {
    const pos = Math.floor(index / 2 ** h)
    const sibling = nodes[h]
    const sibOffset = pos ^ 1
    const leaves = []
    const isLeft = pos % 2 === 0
    const sibLeaf = (isLeft && sibling === working)
      ? { offset: sibOffset, duplicate: true }
      : { offset: sibOffset, hash: sibling }
    if (h === 0) {
      const own = { offset: pos, hash: txid, txid: true }
      leaves.push(...(isLeft ? [own, sibLeaf] : [sibLeaf, own]))
    } else {
      leaves.push(sibLeaf)
    }
    path.push(leaves)
    working = isLeft ? pairHash(working, sibling) : pairHash(sibling, working)
  }
  return new MerklePath(height, path)
}

/** BEEF (V1) holding the transaction and its BUMP. */
export function buildBeef (rawHex, bump) {
  const tx = Transaction.fromHex(rawHex)
  tx.merklePath = bump
  const beef = new Beef(BEEF_V1)
  beef.mergeTransaction(tx)
  return { beef, txid: tx.id('hex') }
}

export function beefHex (rawHex, bump) {
  return buildBeef(rawHex, bump).beef.toHex()
}

export function beefBytes (rawHex, bump) {
  return Buffer.from(buildBeef(rawHex, bump).beef.toBinary())
}

export function atomicBeefBytes (rawHex, bump) {
  const { beef, txid } = buildBeef(rawHex, bump)
  return Buffer.from(beef.toBinaryAtomic(txid))
}

/** Hash of raw bytes as a txid (display hex). */
export function txidOf (rawHex) {
  return Buffer.from(sha256d(Buffer.from(rawHex, 'hex'))).reverse().toString('hex')
}

/**
 * Raw transaction for a BEEF: store, then mesh mempool, then the explorer hex read.
 * The bytes must hash to the requested txid. Returns null when none is found.
 */
export async function fetchRawForBeef (txid, { store, txRelay, fetchHex, maxBytes = 1048576 }) {
  const sources = [
    async () => (store ? store.getTx(txid) : null),
    async () => (txRelay && txRelay.mempool ? txRelay.mempool.get(txid) : null),
    async () => (fetchHex ? fetchHex(txid) : null)
  ]
  for (const src of sources) {
    let hex = null
    try { hex = await src() } catch { hex = null }
    if (typeof hex !== 'string' || !/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) continue
    if (hex.length / 2 > maxBytes) { const e = new Error('transaction too large for BEEF'); e.code = 'TOO_LARGE'; throw e }
    if (txidOf(hex) === txid) return hex.toLowerCase()
  }
  return null
}

