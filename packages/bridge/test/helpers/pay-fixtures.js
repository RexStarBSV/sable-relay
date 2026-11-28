import { PrivateKey, Transaction, P2PKH, UnlockingScript, MerklePath, KeyDeriver, Hash, LockingScript, OP } from '@bsv/sdk'

/** Fixtures for BRC-121 and BRC-105 payments. Real transactions, real key derivation, no network. */

export const BRC29 = [2, '3241645161d8']
export const bridgeKey = PrivateKey.fromString('21'.repeat(32))
export const bridgePub = bridgeKey.toPublicKey().toString()
export const bridgeWif = bridgeKey.toWif()
export const payerKey = PrivateKey.fromString('33'.repeat(32))
export const payerPub = payerKey.toPublicKey().toString()

const b64 = (s) => Buffer.from(String(s), 'utf8').toString('base64')

/** Heights used for mined fixtures, and the roots a stub tracker must accept for them. */
export function makeTracker (rootsByHeight = {}) {
  return {
    roots: rootsByHeight,
    async isValidRootForHeight (root, height) {
      if (!(height in this.roots)) throw Object.assign(new Error('unknown height'), { code: 'UNKNOWN_HEIGHT' })
      return this.roots[height] === root
    },
    async currentHeight () { return 900100 }
  }
}

let seedCounter = 100

/**
 * A funding transaction (mined at `height`, a one-transaction block so the root is its txid) paying the payer,
 * and the payment spending it.
 *
 * @param {object} o
 * @param {number} o.sats payment output value
 * @param {number|string} [o.time] x-bsv-time as sent
 * @param {string} [o.nonce] BRC-29 derivation prefix as sent
 * @param {boolean} [o.decoy] put a decoy output first, so the payment is at vout 1
 * @param {'p2pkh'|'p2pk'} [o.template] locking script template for the payment output
 * @param {boolean} [o.badSignature] corrupt the unlocking script
 * @param {number} [o.height] mined height of the funding transaction
 * @param {PrivateKey} [o.signer] who signs the funding input (default the payer)
 * @param {Transaction} [o.funding] spend this (already built, mined) funding transaction instead of making a new one:
 *   a second payment spending the same coin, i.e. a twin with another txid
 */
export async function buildPayment (o) {
  const height = o.height ?? 900001
  const time = o.time ?? Date.now()
  const nonce = o.nonce ?? Buffer.from(`prefix-${++seedCounter}-${Math.random()}`).toString('base64').slice(0, 24)
  const invoice = `${nonce} ${b64(time)}`
  const payeePub = new KeyDeriver(payerKey).derivePublicKey(BRC29, invoice, bridgePub)
  const hash = Hash.hash160(payeePub.encode(true))

  let gp = o.funding
  if (!gp) {
    gp = new Transaction()
    gp.addInput({ sourceTXID: Buffer.alloc(32, ++seedCounter % 250 + 1).toString('hex'), sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
    gp.addOutput({ lockingScript: new P2PKH().lock(payerKey.toPublicKey().toAddress()), satoshis: o.sats + 20000 })
    gp.merklePath = MerklePath.fromCoinbaseTxidAndHeight(gp.id('hex'), height)
  }
  const root = gp.merklePath.computeRoot(gp.id('hex'))

  const tx = new Transaction()
  tx.addInput({ sourceTransaction: gp, sourceOutputIndex: 0, unlockingScriptTemplate: new P2PKH().unlock(o.signer || payerKey) })
  if (o.decoy) tx.addOutput({ lockingScript: new P2PKH().lock(payerKey.toPublicKey().toAddress()), satoshis: 600 })
  const lock = o.template === 'p2pk'
    ? new LockingScript([{ op: 33, data: payeePub.encode(true) }, { op: OP.OP_CHECKSIG }])
    : new P2PKH().lock(hash)
  tx.addOutput({ lockingScript: lock, satoshis: o.sats })
  tx.addOutput({ lockingScript: new P2PKH().lock(payerKey.toPublicKey().toAddress()), change: true })
  await tx.fee()
  await tx.sign()
  if (o.badSignature) {
    tx.inputs[0].unlockingScript = new UnlockingScript([{ op: OP.OP_1 }])
  }
  const vout = o.decoy ? 1 : 0
  const beef = Buffer.from(o.atomic ? tx.toAtomicBEEF() : tx.toBEEF())
  return {
    tx, gp, root, height, vout, nonce, time, invoice,
    txid: tx.id('hex'),
    beefBase64: beef.toString('base64'),
    headers: {
      'x-bsv-beef': beef.toString('base64'),
      'x-bsv-sender': payerPub,
      'x-bsv-nonce': nonce,
      'x-bsv-time': String(time),
      'x-bsv-vout': String(vout)
    },
    suffix: b64(time)
  }
}

/** A user transaction to broadcast (no sources: the raw form). */
export function userTx (seed = 1) {
  const key = PrivateKey.fromString(Buffer.alloc(32, seed + 60).toString('hex'))
  const tx = new Transaction()
  tx.addInput({ sourceTXID: Buffer.alloc(32, seed + 60).toString('hex'), sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
  tx.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), satoshis: 2000 + seed })
  return tx
}
