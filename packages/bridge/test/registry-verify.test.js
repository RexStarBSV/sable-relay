import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { PrivateKey, Transaction, P2PKH, LockingScript, UnlockingScript, OP } from '@bsv/sdk'
import { buildRegistrationTx, buildDeregistrationTx } from '@relay-federation/registry/lib/registration.js'
import { encodeRegistration, extractOpReturnData, decodePayload } from '@relay-federation/registry/lib/cbor.js'
import { PROTOCOL_PREFIX } from '@relay-federation/common/protocol'
import { acceptRecord, acceptRecordVerified, inputSignedBy, MAX_FUTURE_SECONDS } from '../lib/registry-verify.js'
import { latestPerKey } from '../lib/registry-order.js'

function funded (key, sats = 60000) {
  const t = new Transaction()
  t.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), satoshis: sats })
  return { tx_hash: t.id('hex'), tx_pos: 0, value: sats, rawHex: t.toHex() }
}
const regOpts = (key, utxo, timestamp) => ({ wif: key.toWif(), utxos: [utxo], endpoint: 'wss://relay.example.org:8333', capabilities: ['tx_relay'], versions: ['1.0'], networkVersion: '1.0', stakeTxid: new Uint8Array(32), meshId: '70016', timestamp })

/** A record that NAMES `named`'s key but is paid for and signed by `signer`. */
async function forged (named, signer, timestamp) {
  const cbor = encodeRegistration({ endpoint: 'ws://evil.example:8333', pubkey: new Uint8Array(named.toPublicKey().encode(true)), capabilities: ['tx_relay'], versions: ['1.0'], network_version: '1.0', stake_txid: new Uint8Array(32), mesh_id: '70016', timestamp })
  const u = funded(signer)
  const tx = new Transaction()
  tx.addInput({ sourceTransaction: Transaction.fromHex(u.rawHex), sourceOutputIndex: 0, unlockingScriptTemplate: new P2PKH().unlock(signer, 'all', false, u.value, new P2PKH().lock(signer.toPublicKey().toAddress())) })
  tx.addOutput({ lockingScript: new LockingScript([{ op: OP.OP_FALSE }, { op: OP.OP_RETURN }, { op: PROTOCOL_PREFIX.length, data: [...Buffer.from(PROTOCOL_PREFIX)] }, { op: cbor.length <= 75 ? cbor.length : OP.OP_PUSHDATA1, data: [...cbor] }]), satoshis: 0 })
  tx.addOutput({ lockingScript: new P2PKH().lock(signer.toPublicKey().toAddress()), change: true })
  await tx.fee(); await tx.sign()
  return Transaction.fromHex(tx.toHex())
}
const entryOf = (tx) => { const o = tx.outputs.find(x => x.satoshis === 0); return decodePayload(extractOpReturnData(o.lockingScript).cborBytes) }

describe('registry records must be signed by the key they name', () => {
  const A = PrivateKey.fromRandom(); const B = PrivateKey.fromRandom()

  it('accepts register and deregister signed by their own key', async () => {
    const r = Transaction.fromHex((await buildRegistrationTx(regOpts(A, funded(A)))).txHex)
    assert.equal(acceptRecord(r, entryOf(r)).ok, true)
    const d = Transaction.fromHex((await buildDeregistrationTx({ wif: A.toWif(), utxos: [funded(A)], reason: 'shutdown' })).txHex)
    assert.equal(acceptRecord(d, entryOf(d)).ok, true)
    assert.equal(inputSignedBy(r, A.toPublicKey().toString()), true)
    assert.equal(inputSignedBy(r, B.toPublicKey().toString()), false)
  })

  it('rejects a record that names another key but is signed by the attacker', async () => {
    const tx = await forged(A, B, Math.floor(Date.now() / 1000))
    assert.equal(Buffer.from(entryOf(tx).pubkey).toString('hex'), A.toPublicKey().toString(), 'payload names A')
    assert.deepEqual(acceptRecord(tx, entryOf(tx)), { ok: false, reason: 'unsigned' })
  })

  it('a forged record with a newer timestamp cannot displace the real one', async () => {
    const real = Transaction.fromHex((await buildRegistrationTx(regOpts(A, funded(A), 1700000000))).txHex)
    const fake = await forged(A, B, 1700009999)
    const recs = [real, fake].map((tx, i) => ({ pubHex: A.toPublicKey().toString(), entry: entryOf(tx), txid: tx.id('hex'), tx })).filter(r => acceptRecord(r.tx, r.entry, { now: 1700010000 * 1000 }).ok)
    assert.equal(latestPerKey(recs).get(A.toPublicKey().toString()).entry.endpoint, 'wss://relay.example.org:8333')
  })

  it('rejects a far-future timestamp even from the key owner; allows up to two hours past the block time', async () => {
    const now = 1800000000
    const far = Transaction.fromHex((await buildRegistrationTx(regOpts(A, funded(A), now + 400 * 86400))).txHex)
    assert.deepEqual(acceptRecord(far, entryOf(far), { now: now * 1000 }), { ok: false, reason: 'future' })
    const near = Transaction.fromHex((await buildRegistrationTx(regOpts(A, funded(A), now + MAX_FUTURE_SECONDS))).txHex)
    assert.equal(acceptRecord(near, entryOf(near), { now: now * 1000 }).ok, true)
    const justOver = Transaction.fromHex((await buildRegistrationTx(regOpts(A, funded(A), now + MAX_FUTURE_SECONDS + 1))).txHex)
    assert.equal(acceptRecord(justOver, entryOf(justOver), { blockTime: now, now: now * 1000 }).ok, false)
    // block time known and earlier than now: the cap follows the block time
    assert.equal(acceptRecord(near, entryOf(near), { blockTime: now - 3600, now: now * 1000 }).ok, false)
  })
})

// ── M4: the full check (source output P2PKH to the named key, real script validation) ──────────
// The SDK caches the raw bytes of a parsed transaction, so a mutated one must be rebuilt to serialise what was changed.
const rebuild = (t) => Transaction.fromHex(new Transaction(t.version, t.inputs, t.outputs, t.lockTime).toHex())
const sourcesOf = (...txs) => async (txid) => { const t = txs.find(x => x.id('hex') === txid); return t ? t.toHex() : null }

function recordScript (cbor) {
  return new LockingScript([{ op: OP.OP_FALSE }, { op: OP.OP_RETURN }, { op: PROTOCOL_PREFIX.length, data: [...Buffer.from(PROTOCOL_PREFIX)] }, { op: cbor.length <= 75 ? cbor.length : OP.OP_PUSHDATA1, data: [...cbor] }])
}
const cborFor = (named, timestamp) => encodeRegistration({ endpoint: 'ws://evil.example:8333', pubkey: new Uint8Array(named.toPublicKey().encode(true)), capabilities: ['tx_relay'], versions: ['1.0'], network_version: '1.0', stake_txid: new Uint8Array(32), mesh_id: '70016', timestamp })

describe('M4: the full signature check', () => {
  const A = PrivateKey.fromRandom(); const X = PrivateKey.fromRandom()
  const now = Math.floor(Date.now() / 1000)

  it('accepts a real register and deregister, with the parents available', async () => {
    const u = funded(A)
    const r = Transaction.fromHex((await buildRegistrationTx(regOpts(A, u, now))).txHex)
    assert.deepEqual(await acceptRecordVerified(r, entryOf(r), sourcesOf(Transaction.fromHex(u.rawHex))), { ok: true })
    const u2 = funded(A)
    const d = Transaction.fromHex((await buildDeregistrationTx({ wif: A.toWif(), utxos: [u2], reason: 'shutdown' })).txHex)
    assert.deepEqual(await acceptRecordVerified(d, entryOf(d), sourcesOf(Transaction.fromHex(u2.rawHex))), { ok: true })
  })

  it('the OP_2DROP OP_1 probe: junk signature and the victim key spent from an attacker-made bare script', async () => {
    // The attacker funds an output that drops two pushes and succeeds...
    const fund = new Transaction()
    fund.addOutput({ lockingScript: new LockingScript([{ op: OP.OP_2DROP }, { op: OP.OP_1 }]), satoshis: 5000 })
    // ...and spends it with <fake DER-shaped push> <victim pubkey>, in a transaction that carries a record naming the victim.
    const fakeSig = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41]
    const tx = new Transaction()
    tx.addInput({ sourceTransaction: fund, sourceOutputIndex: 0, unlockingScript: new UnlockingScript([{ op: fakeSig.length, data: fakeSig }, { op: 33, data: [...A.toPublicKey().encode(true)] }]) })
    tx.addOutput({ lockingScript: recordScript(cborFor(A, now + 7000)), satoshis: 0 })
    tx.addOutput({ lockingScript: new P2PKH().lock(X.toPublicKey().toAddress()), satoshis: 4000 })
    const parsed = Transaction.fromHex(tx.toHex())
    // the old shape check is fooled
    assert.equal(acceptRecord(parsed, entryOf(parsed)).ok, true, 'the shape check alone accepts it')
    // the full check is not
    assert.deepEqual(await acceptRecordVerified(parsed, entryOf(parsed), sourcesOf(fund)), { ok: false, reason: 'not-p2pkh' })
  })

  it('the victim key in a P2PKH input with a signature that does not verify is rejected', async () => {
    // an output really locked to A, spent by X with A's key pushed and X's signature
    const fund = new Transaction(); fund.addOutput({ lockingScript: new P2PKH().lock(A.toPublicKey().toAddress()), satoshis: 5000 })
    const tx = new Transaction()
    tx.addInput({ sourceTransaction: fund, sourceOutputIndex: 0, unlockingScriptTemplate: new P2PKH().unlock(X, 'all', false, 5000, new P2PKH().lock(X.toPublicKey().toAddress())) })
    tx.addOutput({ lockingScript: recordScript(cborFor(A, now)), satoshis: 0 })
    tx.addOutput({ lockingScript: new P2PKH().lock(X.toPublicKey().toAddress()), change: true })
    await tx.fee(); await tx.sign()
    // swap in A's public key next to X's signature
    const p = Transaction.fromHex(tx.toHex())
    const sigBytes = p.inputs[0].unlockingScript.chunks[0].data
    p.inputs[0].unlockingScript = new UnlockingScript([{ op: sigBytes.length, data: sigBytes }, { op: 33, data: [...A.toPublicKey().encode(true)] }])
    const again = rebuild(p)
    assert.equal(acceptRecord(again, entryOf(again)).ok, true, 'shape check fooled')
    assert.deepEqual(await acceptRecordVerified(again, entryOf(again), sourcesOf(fund)), { ok: false, reason: 'bad-signature' })
  })

  it('a record whose source output cannot be obtained does not count', async () => {
    const u = funded(A)
    const r = Transaction.fromHex((await buildRegistrationTx(regOpts(A, u, now))).txHex)
    assert.deepEqual(await acceptRecordVerified(r, entryOf(r), async () => null), { ok: false, reason: 'no-source' })
    assert.deepEqual(await acceptRecordVerified(r, entryOf(r), async () => { throw new Error('down') }), { ok: false, reason: 'unavailable' })
    // a source with the wrong txid is not the source
    const other = funded(A, 61000) // a different transaction
    assert.deepEqual(await acceptRecordVerified(r, entryOf(r), async () => other.rawHex), { ok: false, reason: 'no-source' })
  })

  it('an owner signature that does not commit to the outputs (SIGHASH_NONE) does not count', async () => {
    const fund = new Transaction(); fund.addOutput({ lockingScript: new P2PKH().lock(A.toPublicKey().toAddress()), satoshis: 5000 })
    const tx = new Transaction()
    tx.addInput({ sourceTransaction: fund, sourceOutputIndex: 0, unlockingScriptTemplate: new P2PKH().unlock(A, 'none', false, 5000, new P2PKH().lock(A.toPublicKey().toAddress())) })
    tx.addOutput({ lockingScript: recordScript(cborFor(A, now)), satoshis: 0 })
    tx.addOutput({ lockingScript: new P2PKH().lock(X.toPublicKey().toAddress()), satoshis: 4000 })
    await tx.sign()
    const p = Transaction.fromHex(tx.toHex())
    assert.deepEqual(await acceptRecordVerified(p, entryOf(p), sourcesOf(fund)), { ok: false, reason: 'bad-signature' })
  })

  it('a record edited after signing fails', async () => {
    const u = funded(A)
    const built = await buildRegistrationTx(regOpts(A, u, now))
    const t = Transaction.fromHex(built.txHex)
    const i = t.outputs.findIndex(o => o.satoshis === 0)
    t.outputs[i].lockingScript = recordScript(cborFor(A, now))
    const edited = rebuild(t)
    assert.deepEqual(await acceptRecordVerified(edited, entryOf(edited), sourcesOf(Transaction.fromHex(u.rawHex))), { ok: false, reason: 'bad-signature' })
  })

  it('still applies the cheap checks first (unsigned, future)', async () => {
    const tx = await forged(A, X, now)
    assert.equal((await acceptRecordVerified(tx, entryOf(tx), async () => null)).reason, 'unsigned')
    const far = Transaction.fromHex((await buildRegistrationTx(regOpts(A, funded(A), now + 400 * 86400))).txHex)
    assert.equal((await acceptRecordVerified(far, entryOf(far), async () => null)).reason, 'future')
  })
})
