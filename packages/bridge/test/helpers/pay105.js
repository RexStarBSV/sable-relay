import { Transaction, P2PKH, UnlockingScript, MerklePath, KeyDeriver, Hash } from '@bsv/sdk'
import { BRC29, bridgePub, payerKey } from './pay-fixtures.js'

let n = 0

/**
 * A BRC-105 payment: the transaction (Atomic BEEF) and the x-bsv-payment header value.
 * @param {object} o
 * @param {string} o.prefix  derivation prefix issued by the bridge
 * @param {string} [o.suffix]
 * @param {number} o.sats
 * @param {boolean} [o.decoy] payment output at index 1 instead of 0
 * @param {object} [o.signer] key that signs and derives (default the payer)
 * @param {number} [o.height]
 */
export async function buildPayment105 (o) {
  const signer = o.signer || payerKey
  const height = o.height ?? 900001
  const suffix = o.suffix ?? Buffer.from(`sfx-${++n}-${Math.random()}`).toString('base64')
  const payee = new KeyDeriver(signer).derivePublicKey(BRC29, `${o.prefix} ${suffix}`, bridgePub)
  const gp = new Transaction()
  gp.addInput({ sourceTXID: Buffer.alloc(32, (++n % 250) + 1).toString('hex'), sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
  gp.addOutput({ lockingScript: new P2PKH().lock(signer.toPublicKey().toAddress()), satoshis: o.sats + 20000 })
  gp.merklePath = MerklePath.fromCoinbaseTxidAndHeight(gp.id('hex'), height)
  const root = gp.merklePath.computeRoot(gp.id('hex'))
  const tx = new Transaction()
  tx.addInput({ sourceTransaction: gp, sourceOutputIndex: 0, unlockingScriptTemplate: new P2PKH().unlock(signer) })
  if (o.decoy) tx.addOutput({ lockingScript: new P2PKH().lock(signer.toPublicKey().toAddress()), satoshis: 600 })
  tx.addOutput({ lockingScript: new P2PKH().lock(Hash.hash160(payee.encode(true))), satoshis: o.sats })
  tx.addOutput({ lockingScript: new P2PKH().lock(signer.toPublicKey().toAddress()), change: true })
  await tx.fee()
  await tx.sign()
  const transaction = Buffer.from(tx.toAtomicBEEF()).toString('base64')
  return {
    tx, root, height, transaction, prefix: o.prefix, suffix, txid: tx.id('hex'),
    header: JSON.stringify({ derivationPrefix: o.prefix, derivationSuffix: suffix, transaction })
  }
}
