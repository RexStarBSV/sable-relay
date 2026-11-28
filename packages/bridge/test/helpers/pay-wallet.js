import { CompletedProtoWallet, PrivateKey, Transaction, P2PKH, LockingScript, UnlockingScript, MerklePath } from '@bsv/sdk'

/**
 * A test wallet: a real CompletedProtoWallet (keys, HMACs, signatures, BRC-29 derivation) plus a
 * createAction that builds and signs a real transaction from a fixture coin and returns it as
 * Atomic BEEF. The fixture coin is "mined" in a one-transaction block; the root is handed to
 * `onFunding(height, root)` so a stub tracker can accept it.
 */
let counter = 0
export class TestWallet extends CompletedProtoWallet {
  constructor (key, { onFunding = () => {}, height = 900001 } = {}) {
    super(key)
    this.key = key
    this.onFunding = onFunding
    this.height = height
    this.actions = []
  }

  async createAction (args) {
    this.actions.push(args)
    const me = this.key.toPublicKey().toAddress()
    const total = args.outputs.reduce((n, o) => n + o.satoshis, 0)
    const gp = new Transaction()
    gp.addInput({ sourceTXID: Buffer.alloc(32, (++counter % 250) + 1).toString('hex'), sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
    gp.addOutput({ lockingScript: new P2PKH().lock(me), satoshis: total + 20000 })
    gp.merklePath = MerklePath.fromCoinbaseTxidAndHeight(gp.id('hex'), this.height)
    this.onFunding(this.height, gp.merklePath.computeRoot(gp.id('hex')))
    const tx = new Transaction()
    tx.addInput({ sourceTransaction: gp, sourceOutputIndex: 0, unlockingScriptTemplate: new P2PKH().unlock(this.key) })
    for (const o of args.outputs) tx.addOutput({ lockingScript: LockingScript.fromHex(o.lockingScript), satoshis: o.satoshis })
    tx.addOutput({ lockingScript: new P2PKH().lock(me), change: true })
    await tx.fee()
    await tx.sign()
    return { txid: tx.id('hex'), tx: tx.toAtomicBEEF() }
  }
}

export const walletKey = (seed = 0x41) => PrivateKey.fromString(Buffer.alloc(32, seed).toString('hex'))
