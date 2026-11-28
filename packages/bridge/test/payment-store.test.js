import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PersistentStore } from '../lib/persistent-store.js'

const T1 = 'a'.repeat(64)
const T2 = 'b'.repeat(64)
let store
let dir
async function open (reuse = false) {
  if (!reuse) dir = await mkdtemp(join(tmpdir(), 'bridge-paystore-'))
  store = new PersistentStore(dir)
  await store.open()
}
afterEach(async () => {
  if (store) await store.close().catch(() => {})
  store = null
  if (dir) await rm(dir, { recursive: true, force: true })
  dir = null
})
const rec = (txid, vout = 0, extra = {}) => ({ txid, vout, scheme: 'brc121', satoshis: 1000, senderIdentityKey: '02' + '11'.repeat(32), derivationPrefix: 'pre', derivationSuffix: 'suf', routeKey: 'POST:/v1/tx', rawHex: '00', state: 'verified', createdAt: Date.now(), ...extra })

describe('BRC payment store methods', () => {
  it('writes, reads, lists and updates a receive record, and keeps it across a reopen', async () => {
    await open()
    await store.putReceiveRecord(rec(T1))
    await store.putReceiveRecord(rec(T2, 1, { state: 'accepted' }))
    assert.equal((await store.getReceiveRecord(T1, 0)).state, 'verified')
    assert.equal(await store.getReceiveRecord(T1, 1), null)
    assert.equal((await store.getReceiveRecords()).length, 2)
    assert.deepEqual((await store.getReceiveRecords({ states: ['accepted'] })).map(r => r.txid), [T2])
    assert.equal(await store.updateReceiveRecord(T1, 0, { state: 'not-broadcast', outcome: 'not-broadcast' }), true)
    assert.equal(await store.updateReceiveRecord(T1, 9, { state: 'x' }), false)
    await store.close()
    await open(true)
    assert.equal((await store.getReceiveRecord(T1, 0)).state, 'not-broadcast')
  })

  it('rejects a malformed record', async () => {
    await open()
    await assert.rejects(store.putReceiveRecord({ txid: 'zz', vout: 0 }))
    await assert.rejects(store.putReceiveRecord({ txid: T1, vout: 'x' }))
  })

  it('finalizeBrcPayment is one atomic batch: receipt, accepted record and attempt together', async () => {
    await open()
    await store.putReceiveRecord(rec(T1))
    assert.equal((await store.claimTxid(T1, { routeKey: 'POST:/v1/tx', price: 1000, createdAt: Date.now() })).ok, true)
    await store.finalizeBrcPayment({ txid: T1, vout: 0, receipt: { txid: T1, satoshisPaid: '1000' }, recordPatch: { state: 'accepted', outcome: 'served', httpStatus: 200 }, attempt: { routeKey: 'POST:/v1/tx', txid: T2, paidAt: Date.now(), scheme: 'brc121' } })
    assert.equal((await store.getReceiveRecord(T1, 0)).state, 'accepted')
    assert.equal((await store.claimTxid(T1, { routeKey: 'x', price: 1, createdAt: 1 })).ok, false)
    assert.equal(await store.hasPaidAttempt('POST:/v1/tx', T2, 3600000), true)
  })

  it('injected crash in the batch leaves nothing half-written', async () => {
    await open()
    await store.putReceiveRecord(rec(T1))
    await store.claimTxid(T1, { routeKey: 'POST:/v1/tx', price: 1000, createdAt: Date.now() })
    const real = store._paymentReceipts.batch.bind(store._paymentReceipts)
    store._paymentReceipts.batch = async () => { throw new Error('crash') }
    await assert.rejects(store.finalizeBrcPayment({ txid: T1, vout: 0, receipt: { txid: T1 }, recordPatch: { state: 'accepted' }, attempt: { routeKey: 'POST:/v1/tx', txid: T2, paidAt: Date.now(), scheme: 'brc121' } }), /crash/)
    store._paymentReceipts.batch = real
    assert.equal((await store.getReceiveRecord(T1, 0)).state, 'verified') // record unchanged
    assert.equal(await store.hasPaidAttempt('POST:/v1/tx', T2, 3600000), false)
    // the claim is still only a claim (cleanup may remove it); the record is untouched either way
    assert.equal((await store._paymentReceipts.get(`u!${T1}`)).status, 'claimed')
  })

  it('finalize refuses when the record is missing (record is written before broadcast)', async () => {
    await open()
    await assert.rejects(store.finalizeBrcPayment({ txid: T1, vout: 0, receipt: {}, recordPatch: {} }), /no receive record/)
  })

  it('markSwept moves records to swept and unswept totals count only accepted ones', async () => {
    await open()
    await store.putReceiveRecord(rec(T1, 0, { state: 'accepted', satoshis: 700 }))
    await store.putReceiveRecord(rec(T2, 0, { state: 'accepted', satoshis: 300 }))
    await store.putReceiveRecord(rec(T2, 1, { state: 'not-broadcast', satoshis: 999 }))
    assert.deepEqual(await store.getUnsweptTotals(), { sats: 1000, count: 2 })
    await store.markSwept([{ txid: T1, vout: 0 }], 'c'.repeat(64))
    const r = await store.getReceiveRecord(T1, 0)
    assert.equal(r.state, 'swept')
    assert.equal(r.sweptTxid, 'c'.repeat(64))
    assert.deepEqual(await store.getUnsweptTotals(), { sats: 300, count: 1 })
  })

  it('claimPrefix is put-if-absent and survives a reopen', async () => {
    await open()
    assert.equal((await store.claimPrefix('abc=')).ok, true)
    assert.equal((await store.claimPrefix('abc=')).ok, false)
    await store.close()
    await open(true)
    assert.equal((await store.claimPrefix('abc=')).ok, false)
    assert.equal((await store.claimPrefix('abd=')).ok, true)
  })

  it('paid attempts expire after the grace window and are per route and per txid', async () => {
    await open()
    await store.putPaidAttempt('POST:/v1/tx', T1, { scheme: 'x402' })
    const now = Date.now()
    assert.equal(await store.hasPaidAttempt('POST:/v1/tx', T1, 3600000, now + 3599000), true)
    assert.equal(await store.hasPaidAttempt('POST:/v1/tx', T1, 3600000, now + 3601000), false)
    assert.equal(await store.hasPaidAttempt('POST:/v1/tx', T2, 3600000), false)
    assert.equal(await store.hasPaidAttempt('POST:/broadcast', T1, 3600000), false)
  })

  it('pruning and the stale-claim sweep never touch p! records; they drop old a! and n! markers (N11), young ones stay', async () => {
    await open()
    const old = Date.now() - 400 * 24 * 3600 * 1000
    await store.putReceiveRecord(rec(T1, 0, { state: 'accepted', createdAt: old }))
    await store.claimPrefix('young')
    await store._paymentReceipts.put('n!old', { usedAt: old })
    await store.putPaidAttempt('POST:/v1/tx', T2, { paidAt: Date.now() })
    await store.putPaidAttempt('POST:/v1/tx', T1, { paidAt: old })
    await store._paymentReceipts.put(`u!${T2}`, { status: 'receipt', createdAt: old })
    await store.pruneOldReceipts(6)
    await store.cleanupStaleClaims(1)
    assert.ok(await store.getReceiveRecord(T1, 0))
    assert.equal((await store.claimPrefix('young')).ok, false)
    assert.equal((await store.claimPrefix('old')).ok, true) // pruned: burnt again now
    assert.equal(await store._paymentReceipts.get(`a!POST:/v1/tx!${T1}`), undefined)
    assert.ok(await store._paymentReceipts.get(`a!POST:/v1/tx!${T2}`))
    assert.equal(await store._paymentReceipts.get(`u!${T2}`), undefined) // the old x402 receipt is pruned as before
  })
})

describe('claimTxid (shared claim space)', () => {
  it('a second claim of the same txid fails, also when both start together', async () => {
    await open()
    const c = () => store.claimTxid(T1, { routeKey: 'POST:/v1/tx', price: 1, createdAt: Date.now() })
    const [a, b, d] = await Promise.all([c(), c(), c()])
    assert.deepEqual([a.ok, b.ok, d.ok].sort(), [false, false, true])
    assert.equal((await c()).ok, false)
    await store.finalizePayment(T1, { txid: T1 })
    assert.equal((await c()).ok, false) // a receipt blocks for good
    await store.releaseClaim(T1) // never deletes a receipt
    assert.equal((await c()).ok, false)
  })

  it('a released claim can be taken again', async () => {
    await open()
    assert.equal((await store.claimTxid(T1, { routeKey: 'a', price: 1, createdAt: Date.now() })).ok, true)
    await store.releaseClaim(T1)
    assert.equal((await store.claimTxid(T1, { routeKey: 'a', price: 1, createdAt: Date.now() })).ok, true)
  })
})
