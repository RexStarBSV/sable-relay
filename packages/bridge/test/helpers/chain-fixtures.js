import { headerHash, bitsToTarget } from '../../lib/chain-tracker.js'

// Real mainnet headers (block 0 as the checkpoint, blocks 1 and 2 above it).
export const REAL_CHECKPOINT = {
  height: 0,
  hash: '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f',
  bits: 0x1d00ffff
}

function real (height, prevHash, merkleRoot, timestamp, nonce, hash) {
  return { height, hash, prevHash, merkleRoot, timestamp, bits: 0x1d00ffff, nonce, version: 1 }
}

export const REAL_HEADERS = [
  real(1, REAL_CHECKPOINT.hash, '0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098', 1231469665, 2573394689,
    '00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048'),
  real(2, '00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048', '9b0fc92260312ce44e74ef369f5c66bbb85848f2eddd5a7a1cde251e54ccfdd5', 1231469744, 1639830024,
    '000000006a625f06636b8bb6ac7b960a8d03705d1ace08b1a19da3fdcc99ddbd')
]

// A cheap-difficulty chain for tests that need many or competing headers.
export const EASY_BITS = 0x207fffff
export const EASY_CHECKPOINT = { height: 1000, hash: 'ee'.repeat(32), bits: EASY_BITS }

/** Mine one header (grinds the nonce until proof of work holds). */
export function mine (height, prevHash, { bits = EASY_BITS, root, timestamp = 1700000000, version = 0x20000000 } = {}) {
  const merkleRoot = root || (height.toString(16).padStart(8, '0') + 'ab'.repeat(28))
  const target = bitsToTarget(bits)
  for (let nonce = 0; ; nonce++) {
    const h = { height, hash: '', prevHash, merkleRoot, timestamp: timestamp + height, bits, nonce, version }
    h.hash = headerHash(h)
    if (BigInt('0x' + h.hash) <= target) return h
  }
}

/** Mine a run of linked headers above `cp`. */
export function mineChain (cp, count, opts = {}) {
  const out = []
  let prev = cp.hash
  for (let i = 1; i <= count; i++) {
    const h = mine(cp.height + i, prev, opts)
    out.push(h)
    prev = h.hash
  }
  return out
}
