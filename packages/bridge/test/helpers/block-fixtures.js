import { createHash } from 'node:crypto'
import { Transaction, PrivateKey, P2PKH, UnlockingScript } from '@bsv/sdk'

export function sha256d (b) { return createHash('sha256').update(createHash('sha256').update(b).digest()).digest() }

/** Merkle root (display hex) of a list of display-hex txids, Bitcoin rules (odd level duplicates the last). */
export function merkleRootOf (txids) {
  let level = txids.map(t => Buffer.from(t, 'hex').reverse())
  while (level.length > 1) {
    const next = []
    for (let i = 0; i < level.length; i += 2) next.push(sha256d(Buffer.concat([level[i], level[i + 1] ?? level[i]])))
    level = next
  }
  return Buffer.from(level[0]).reverse().toString('hex')
}

export function fakeTxids (n, tag = 'tx') {
  return Array.from({ length: n }, (_, i) => Buffer.from(sha256d(Buffer.from(`${tag}${i}`))).reverse().toString('hex'))
}

/** A real, parseable transaction paying a P2PKH output; no inputs needing a source (coinbase-like). */
export function realTx (seed = 1) {
  const key = PrivateKey.fromString(Buffer.alloc(32, seed).toString('hex'))
  const tx = new Transaction()
  tx.addInput({
    sourceTXID: Buffer.alloc(32, seed).toString('hex'),
    sourceOutputIndex: 0,
    unlockingScript: UnlockingScript.fromASM('OP_0'),
    sequence: 0xffffffff
  })
  tx.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), satoshis: 1000 + seed })
  return tx
}

/** Reference proof, written independently of the bridge: { nodes (display hex), index }. */
export function merkleProofOf (txids, index) {
  let level = txids.map(t => Buffer.from(t, 'hex').reverse())
  let idx = index
  const nodes = []
  while (level.length > 1) {
    const sib = level[(idx ^ 1) < level.length ? (idx ^ 1) : idx]
    nodes.push(Buffer.from(sib).reverse().toString('hex'))
    const next = []
    for (let i = 0; i < level.length; i += 2) next.push(sha256d(Buffer.concat([level[i], level[i + 1] ?? level[i]])))
    level = next
    idx >>= 1
  }
  return { nodes, index }
}

export function keyFor (seed) { return PrivateKey.fromString(Buffer.alloc(32, seed).toString('hex')) }

/**
 * gp (mined, BUMP attached) -> parent (unmined) -> child (the subject), all signed, paying key seed 9.
 */
export async function chainFixture () {
  const { MerklePath } = await import('@bsv/sdk')
  const key = keyFor(9)
  const gp = new Transaction()
  gp.addInput({ sourceTXID: Buffer.alloc(32, 5).toString('hex'), sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
  gp.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), satoshis: 100000 })
  gp.merklePath = MerklePath.fromCoinbaseTxidAndHeight(gp.id('hex'), 500)
  const spend = async (src) => {
    const t = new Transaction()
    t.addInput({ sourceTransaction: src, sourceOutputIndex: 0, unlockingScriptTemplate: new P2PKH().unlock(key) })
    t.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), change: true })
    await t.fee()
    await t.sign()
    return t
  }
  const parent = await spend(gp)
  const child = await spend(parent)
  return { key, gp, parent, child }
}
