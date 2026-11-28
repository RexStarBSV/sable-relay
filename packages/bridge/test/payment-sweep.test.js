import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { Transaction, P2PKH, PrivateKey, MerklePath } from '@bsv/sdk'

/** Treat the source transactions as mined, so a scripts-only check looks at the spend itself. */
const proven = (tx) => { for (const i of tx.inputs) i.sourceTransaction.merklePath = MerklePath.fromCoinbaseTxidAndHeight(i.sourceTransaction.id('hex'), 1) }
import { inproc } from './helpers/inproc.js'
import { buildPayment, userTx, bridgePub, bridgeWif, bridgeKey, payerPub, makeTracker } from './helpers/pay-fixtures.js'
import { payRig, sleep } from './helpers/pay-rig.js'
import { arcSays, arcAccepts, offline } from './helpers/net-mock.js'
import { buildSweep, runSweep, DUST } from '../lib/payment-sweep.js'
import { getIdentity } from '../lib/bridge-identity.js'

const origError = console.error
const origLog = console.log
const realFetch = globalThis.fetch
let net = arcAccepts
let rigs = []
afterEach(async () => {
  console.error = origError
  console.log = origLog
  globalThis.fetch = realFetch
  net = arcAccepts
  for (const r of rigs) await r.close()
  rigs = []
})
async function rig (o) {
  console.error = () => {}
  console.log = () => {}
  globalThis.fetch = async (u, init) => net(String(u), init)
  const r = await payRig(o)
  rigs.push(r)
  return r
}

const alive = async () => 'alive'
const config = { wif: bridgeWif, pubkeyHex: bridgeKey.toPublicKey().toString() }
const recordOf = (p, extra = {}) => ({
  txid: p.txid, vout: p.vout, scheme: 'brc121', satoshis: p.tx.outputs[p.vout].satoshis,
  senderIdentityKey: payerPub, derivationPrefix: p.nonce, derivationSuffix: p.suffix,
  routeKey: 'POST:/v1/tx', rawHex: p.tx.toHex(), state: 'accepted', createdAt: Date.now(), sweptTxid: null, ...extra
})

describe('sweep: transactions only, no network', () => {
  it('one transaction from two receive records verifies (scripts) when signed with the derived keys', async () => {
    const a = await buildPayment({ sats: 1500 })
    const b = await buildPayment({ sats: 2500, decoy: true })
    const built = await buildSweep({ config, records: [recordOf(a), recordOf(b)] })
    assert.equal(built.tx.inputs.length, 2)
    assert.equal(built.total, 4000)
    assert.ok(built.sweepSats > 3000 && built.sweepSats < 4000)
    proven(built.tx)
    assert.equal(await built.tx.verify('scripts only'), true)
    // the single output goes to the bridge's main address
    const main = new P2PKH().lock(bridgeKey.toPublicKey().toAddress()).toHex()
    assert.equal(built.tx.outputs[0].lockingScript.toHex(), main)
    // and it parses back to the same transaction
    assert.equal(Transaction.fromHex(built.rawHex).id('hex'), built.txid)
  })

  it('signed with the main key instead, the same inputs do not verify', async () => {
    const a = await buildPayment({ sats: 1500 })
    const tx = new Transaction()
    tx.addInput({ sourceTransaction: a.tx, sourceOutputIndex: a.vout, unlockingScriptTemplate: new P2PKH().unlock(bridgeKey) })
    tx.addOutput({ lockingScript: new P2PKH().lock(bridgeKey.toPublicKey().toAddress()), change: true })
    await tx.fee()
    await tx.sign()
    proven(tx)
    let ok
    try { ok = await tx.verify('scripts only') } catch { ok = false }
    assert.equal(ok, false)
  })

  it('the derived key is the bridge-side half of the BRC-29 pair (script match is what the gate checks)', async () => {
    const a = await buildPayment({ sats: 1000 })
    const key = getIdentity(config).keyDeriver.derivePrivateKey([2, '3241645161d8'], `${a.nonce} ${a.suffix}`, payerPub)
    const hash = a.tx.outputs[a.vout].lockingScript.toHex()
    assert.equal(hash, new P2PKH().lock(key.toPublicKey().toAddress()).toHex())
  })

  it('a wrong sender in the record cannot spend', async () => {
    const a = await buildPayment({ sats: 1500 })
    const built = await buildSweep({ config, records: [recordOf(a, { senderIdentityKey: PrivateKey.fromString('55'.repeat(32)).toPublicKey().toString() })] })
    proven(built.tx)
    let ok
    try { ok = await built.tx.verify('scripts only') } catch { ok = false }
    assert.equal(ok, false)
  })
})

describe('runSweep', () => {
  async function withRecords (n, extra = () => ({})) {
    const r = await rig()
    const ps = []
    for (let i = 0; i < n; i++) {
      const p = await buildPayment({ sats: 1500 + i })
      ps.push(p)
      await r.store.putReceiveRecord(recordOf(p, extra(i)))
    }
    return { r, ps }
  }

  it('accepted records are swept: records swept, sweep output joins utxos, sweep tx stored', async () => {
    const { r, ps } = await withRecords(2)
    const sent = []
    const out = await runSweep({ config, store: r.store, checkLive: alive, broadcast: async (j) => { sent.push(j); return true } })
    assert.equal(out.swept, 2)
    assert.equal(sent.length, 1)
    assert.deepEqual(sent[0].ancestors, []) // accepted payments are already on the network
    for (const p of ps) {
      const rec = await r.store.getReceiveRecord(p.txid, 0)
      assert.equal(rec.state, 'swept')
      assert.equal(rec.sweptTxid, out.txid)
    }
    assert.equal(await r.store.getTx(out.txid), sent[0].rawHex)
    const utxos = await r.store.getUnspentUtxos()
    assert.equal(utxos.length, 1)
    assert.equal(utxos[0].txid, out.txid)
    assert.equal(utxos[0].satoshis, out.sats)
    // the derived-key outputs never entered the utxo set
    assert.ok(!utxos.some(u => ps.some(p => p.txid === u.txid)))
    assert.deepEqual(await r.store.getUnsweptTotals(), { sats: 0, count: 0 })
    // nothing more to do
    assert.equal((await runSweep({ config, store: r.store, checkLive: alive, broadcast: async () => { throw new Error('no') } })).swept, 0)
  })

  it('S3: a sweep that was not accepted stays sweeping with its bytes, and the next run rebroadcasts the SAME bytes (no conflicting second sweep)', async () => {
    const { r, ps } = await withRecords(2)
    const first = []
    const out = await runSweep({ config, store: r.store, checkLive: alive, broadcast: async (j) => { first.push(j); return false } })
    assert.equal(out.failed, true)
    for (const p of ps) {
      const rec = await r.store.getReceiveRecord(p.txid, 0)
      assert.equal(rec.state, 'sweeping')
      assert.equal(rec.sweptTxid, out.txid)
      assert.equal(rec.sweepRawHex, first[0].rawHex)
    }
    assert.equal((await r.store.getUnspentUtxos()).length, 0)
    const again = []
    const out2 = await runSweep({ config, store: r.store, checkLive: alive, broadcast: async (j) => { again.push(j); return true } })
    assert.equal(again.length, 1) // no new sweep was built: only the stored one is rebroadcast
    assert.equal(again[0].rawHex, first[0].rawHex)
    assert.deepEqual(out2.resumed, [out.txid])
    for (const p of ps) assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'swept')
    assert.equal((await r.store.getUnspentUtxos()).length, 1)
  })

  it('S3/R2: abandon decides from the network and never builds a new sweep in the same job', async () => {
    const { r, ps } = await withRecords(1)
    await runSweep({ config, store: r.store, checkLive: alive, broadcast: async () => false })
    assert.equal((await r.store.getReceiveRecord(ps[0].txid, 0)).state, 'sweeping')
    const sent = []
    const out = await runSweep({ config, store: r.store, checkLive: async () => 'dead', abandon: true, broadcast: async (j) => { sent.push(j); return false } })
    assert.equal(sent.length, 0)
    assert.equal(out.swept, 0)
    assert.equal((await r.store.getReceiveRecord(ps[0].txid, 0)).state, 'accepted')
  })

  it('S3: a dead record is marked dead before building, never blocks a later sweep, and writes no utxos entry', async () => {
    const { r, ps } = await withRecords(3)
    const deadId = ps[0].txid
    const out = await runSweep({ config, store: r.store, checkLive: async (t) => t === deadId ? 'dead' : 'alive', broadcast: async () => true })
    assert.equal(out.dead, 1)
    assert.equal(out.swept, 2)
    assert.equal((await r.store.getReceiveRecord(deadId, 0)).state, 'dead')
    const utxos = await r.store.getUnspentUtxos()
    assert.equal(utxos.length, 1)
    assert.ok(!utxos.some(u => u.txid === deadId))
    // a later sweep does not include the dead one either
    const p = await buildPayment({ sats: 1700 })
    await r.store.putReceiveRecord(recordOf(p))
    const sent = []
    await runSweep({ config, store: r.store, checkLive: async (t) => t === deadId ? 'dead' : 'alive', broadcast: async (j) => { sent.push(j); return true } })
    assert.equal(sent.length, 1)
    assert.ok(!sent[0].rawHex.includes(deadId.match(/../g).reverse().join('')))
    assert.equal((await r.store.getReceiveRecord(deadId, 0)).state, 'dead')
  })

  it('S3: a record the network cannot vouch for is left for a later run (not swept, not dead)', async () => {
    const { r, ps } = await withRecords(1)
    const out = await runSweep({ config, store: r.store, checkLive: async () => 'unknown', broadcast: async () => { throw new Error('no') } })
    assert.equal(out.swept, 0)
    assert.equal(out.unverified, 1)
    assert.equal((await r.store.getReceiveRecord(ps[0].txid, 0)).state, 'accepted')
  })

  it('S4: the fee defaults to 100 sat/kB and inputs worth less than about twice their own fee are left out and reported', async () => {
    const r = await rig()
    const big = await buildPayment({ sats: 5000 })
    const small = await buildPayment({ sats: 20 }) // fee for a 148-byte input at 100 sat/kB is 15: 20 < 30
    await r.store.putReceiveRecord(recordOf(big))
    await r.store.putReceiveRecord(recordOf(small))
    const sent = []
    const out = await runSweep({ config, store: r.store, checkLive: alive, broadcast: async (j) => { sent.push(j); return true } })
    assert.equal(out.swept, 1)
    assert.equal(out.skippedSmall, 1)
    assert.equal(out.skippedSats, 20)
    assert.equal((await r.store.getReceiveRecord(small.txid, 0)).state, 'accepted')
    // one input, one output: about 192 bytes, so a fee near 20 sats at 100 sat/kB (1000 sat/kB would be about 190)
    const fee = 5000 - out.sats
    assert.ok(fee >= 15 && fee <= 40, 'fee was ' + fee)
  })

  it('crash after the broadcast: the records say sweeping, the next run finishes with the same transaction', async () => {
    const { r, ps } = await withRecords(2)
    let first
    const real = r.store.markSwept.bind(r.store)
    r.store.markSwept = async () => { throw new Error('crash') }
    await assert.rejects(runSweep({ config, store: r.store, checkLive: alive, broadcast: async (j) => { first = j; return true } }), /crash/)
    r.store.markSwept = real
    for (const p of ps) assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'sweeping')
    const second = []
    const out = await runSweep({ config, store: r.store, checkLive: alive, broadcast: async (j) => { second.push(j); return true } })
    assert.equal(second[0].rawHex, first.rawHex) // the same bytes, not a conflicting sweep
    assert.equal(second[0].txid, first.txid)
    assert.deepEqual(out.resumed, [first.txid])
    for (const p of ps) assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'swept')
    assert.equal((await r.store.getUnspentUtxos()).length, 1)
  })

  it('crash before the broadcast leaves the intent; the next run resumes it', async () => {
    const { r, ps } = await withRecords(1)
    let first
    const out = await runSweep({ config, store: r.store, checkLive: alive, broadcast: async (j) => { first = j; throw new Error('power cut') } })
    // a thrown broadcast is ambiguous: the record stays sweeping with the stored bytes
    assert.equal(out.failed, true)
    assert.equal((await r.store.getReceiveRecord(ps[0].txid, 0)).state, 'sweeping')
    const second = await runSweep({ config, store: r.store, checkLive: alive, broadcast: async (j) => { assert.equal(j.rawHex, first.rawHex); return true } })
    assert.deepEqual(second.resumed, [first.txid])
  })

  it('verified and not-broadcast records are left alone unless asked for; then their payment goes first', async () => {
    const r = await rig()
    const a = await buildPayment({ sats: 1500 })
    const b = await buildPayment({ sats: 1600 })
    await r.store.putReceiveRecord(recordOf(a, { state: 'verified' }))
    await r.store.putReceiveRecord(recordOf(b, { state: 'not-broadcast' }))
    const none = await runSweep({ config, store: r.store, checkLive: alive, broadcast: async () => { throw new Error('no') } })
    assert.equal(none.swept, 0)
    const sent = []
    const out = await runSweep({ config, store: r.store, includeStates: ['verified', 'not-broadcast', 'bogus'], checkLive: alive, broadcast: async (j) => { sent.push(j); return true } })
    assert.equal(out.swept, 2)
    assert.deepEqual(sent[0].ancestors.map(x => x.txid).sort(), [a.txid, b.txid].sort())
  })

  it('dust after the fee is not swept; the cap on inputs is honoured', async () => {
    const r = await rig()
    const tiny = await buildPayment({ sats: 300 })
    await r.store.putReceiveRecord(recordOf(tiny))
    const out = await runSweep({ config, store: r.store, checkLive: alive, broadcast: async () => { throw new Error('no') } })
    assert.equal(out.belowDust, true)
    assert.ok(DUST === 546)
    assert.equal((await r.store.getReceiveRecord(tiny.txid, 0)).state, 'accepted')
    const { r: r2 } = await withRecords(3)
    const sent = []
    const o2 = await runSweep({ config, store: r2.store, maxInputs: 2, checkLive: alive, broadcast: async (j) => { sent.push(j); return true } })
    assert.equal(o2.swept, 2)
    assert.equal((await r2.store.getReceiveRecords({ states: ['accepted'] })).length, 1)
  })
})

describe('payment routes (operator)', () => {
  const poll = async (r, jobId) => {
    for (let i = 0; i < 200; i++) { const j = r.server._jobs.get(jobId); if (j && j.done) return j; await sleep(25) }
    throw new Error('job did not finish')
  }

  it('GET /payments and POST /payments/sweep need the secret', async () => {
    const r = await rig()
    assert.equal((await inproc(r.server, { url: '/payments' })).status, 401)
    assert.equal((await inproc(r.server, { method: 'POST', url: '/payments/sweep', body: '{}' })).status, 401)
  })

  it('paid, listed, exported, swept by the manual route; there is no automatic sweep', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: makeTracker({ [p.height]: p.root }) })
    const paid = await inproc(r.server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json', ...p.headers }, body: JSON.stringify({ rawTx: userTx(1).toHex() }) })
    assert.equal(paid.status, 200)
    await sleep(50)
    const auth = { Authorization: 'Bearer s3cret' }
    // coins are unswept and stay so: nothing swept on its own
    const st = (await inproc(r.server, { url: '/status', headers: auth })).json()
    assert.equal(st.wallet.unsweptSats, 1000)
    assert.equal(st.wallet.unsweptCount, 1)
    assert.equal((await r.store.getUnspentUtxos()).length, 0)
    const list = (await inproc(r.server, { url: '/payments', headers: auth })).json()
    assert.equal(list.unswept.sats, 1000)
    assert.equal(list.records.length, 1)
    assert.equal(list.records[0].derivationPrefix, undefined) // summary leaves the derivation strings out
    const exp = (await inproc(r.server, { url: '/payments?export=1', headers: auth })).json()
    assert.equal(exp.records[0].derivationPrefix, p.nonce)
    assert.equal(exp.records[0].rawHex, p.tx.toHex())

    const sw = await inproc(r.server, { method: 'POST', url: '/payments/sweep', headers: auth, body: '{}' })
    assert.equal(sw.status, 202)
    const job = await poll(r, sw.json().jobId)
    assert.equal(job.status, 'completed', JSON.stringify(job.events.slice(-2)))
    assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'swept')
    assert.equal((await r.store.getUnspentUtxos()).length, 1)
    const after = (await inproc(r.server, { url: '/status', headers: auth })).json()
    assert.equal(after.wallet.unsweptSats, 0)
  })
})
