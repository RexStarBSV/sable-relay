import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PersistentStore } from '../lib/persistent-store.js'

let store
let dir
const quiet = { log: null }
const id = (c) => String(c).padStart(64, '0')
const hexOf = (n, seed = 1) => Buffer.from(Array.from({ length: n }, (_, i) => (i * 31 + seed) & 0xff)).toString('hex')

async function mk () {
  dir = await mkdtemp(join(tmpdir(), 'txbin-'))
}
async function openStore (Cls = PersistentStore) {
  store = new Cls(dir)
  await store.open()
  return store
}
async function closeStore () {
  if (store) { try { await store.close() } catch {} store = null }
}
// Seed a store the OLD way: legacy hex text in `txs`, no migration flags.
async function seedOld (entries) {
  await openStore()
  for (const [k, v] of entries) await store._txs.put(k, v)
  await store._meta.del('txsBinMigration')
  await store._meta.del('txsOldDeleted')
  await closeStore()
}
async function count (sub) { let n = 0; for await (const _k of sub.keys()) n++; return n } // eslint-disable-line no-unused-vars
async function dump (subs) {
  const out = []
  for (const l of subs) { const o = []; for await (const kv of l.iterator()) o.push(kv); out.push(o) }
  return JSON.stringify(out)
}

describe('tx body binary storage', () => {
  afterEach(async () => { await closeStore(); if (dir) await rm(dir, { recursive: true, force: true }); dir = null })

  it('(a) round-trips small and large hex', async () => {
    await mk(); await openStore()
    const small = hexOf(10)
    const large = hexOf(100 * 1024, 7)
    await store.putTx(id(1), small)
    await store.putTx(id(2), large)
    assert.equal(await store.getTx(id(1)), small)
    assert.equal(await store.getTx(id(2)), large)
    assert.ok(Buffer.isBuffer(await store._txsBin.get(id(2))))
    await store.putTx(id(3), 'ABCDEF')
    assert.equal(await store.getTx(id(3)), 'abcdef')
  })

  it('(b) invalid hex throws and writes nothing', async () => {
    await mk(); await openStore()
    for (const bad of ['abc', 'zz', 'ab cd', null, undefined, 42, Buffer.from('ab')]) {
      await assert.rejects(() => store.putTx(id(9), bad), TypeError)
    }
    assert.equal(await store.getTx(id(9)), null)
    assert.equal(await count(store._txSeen), 0)
    assert.equal(await count(store._txsBin), 0)
  })

  it('(c) migrates a legacy-seeded store and deletes the old txs', async () => {
    await mk()
    const entries = []
    for (let i = 0; i < 2500; i++) entries.push([id(i + 1), hexOf(20 + (i % 50), i)])
    entries.push([id('upper'), 'ABCDEF01'])
    await seedOld(entries)
    await openStore()
    for (const [k, v] of entries) assert.equal(await store.getTx(k), v.toLowerCase())
    assert.equal(await store.getMeta('txsBinMigration'), 'done')
    assert.equal(await store.getMeta('txsOldDeleted'), 'done')
    assert.equal(await count(store._txsBin), entries.length)
    assert.equal(await count(store._txs), 0)
  })

  it('(c2) empty store completes trivially', async () => {
    await mk(); await openStore()
    assert.equal(await store.getMeta('txsBinMigration'), 'done')
    assert.equal(await store.getMeta('txsOldDeleted'), 'done')
  })

  it('(d) resumes after interruption (partial copy, flag unset)', async () => {
    await mk()
    const entries = []
    for (let i = 0; i < 30; i++) entries.push([id(i + 1), hexOf(15, i)])
    await seedOld(entries)
    await openStore() // full migration, then rewind to a half-done state
    await closeStore()
    await openStore()
    for (const [k, v] of entries) await store._txs.put(k, v)
    for (const [k] of entries.slice(10)) await store._txsBin.del(k)
    await store._meta.del('txsBinMigration')
    await store._meta.del('txsOldDeleted')
    await closeStore()
    await openStore()
    for (const [k, v] of entries) assert.equal(await store.getTx(k), v)
    assert.equal(await store.getMeta('txsBinMigration'), 'done')
    assert.equal(await count(store._txs), 0)
    assert.equal(await count(store._txsBin), entries.length)
  })

  it('(d2) interrupted Phase 2 (old partly present, flag1 done) re-runs safely', async () => {
    await mk()
    const entries = [[id(1), hexOf(8, 1)], [id(2), hexOf(8, 2)]]
    await seedOld(entries)
    await openStore()
    await store._txs.put(id(1), entries[0][1]) // stale leftover
    await store._meta.del('txsOldDeleted')
    await closeStore()
    await openStore()
    assert.equal(await count(store._txs), 0)
    assert.equal(await store.getTx(id(1)), entries[0][1])
    assert.equal(await store.getMeta('txsOldDeleted'), 'done')
  })

  it('(e) verification catches corruption and prevents done (count mismatch)', async () => {
    await mk()
    await seedOld([[id(1), hexOf(8, 1)], [id(2), hexOf(8, 2)]])
    class Stray extends PersistentStore {
      async _afterTxsBinCopy () { await this._txsBin.put(id('f'), Buffer.from('00', 'hex')) }
    }
    store = new Stray(dir)
    await assert.rejects(() => store.open(), /count mismatch/)
    store = null
    // flag must not be set, old data untouched
    const s2 = new PersistentStore(dir)
    s2.db = null
    store = s2
    // reopening with normal code: stray entry makes count differ again -> still fails loud
    await assert.rejects(() => s2.open(), /count mismatch/)
    store = null
  })

  it('(e2) verification catches a corrupted body (round-trip mismatch)', async () => {
    await mk()
    await seedOld([[id(1), hexOf(8, 1)], [id(2), hexOf(8, 2)]])
    class Corrupt extends PersistentStore {
      async _afterTxsBinCopy () { await this._txsBin.put(id(1), Buffer.from('deadbeef', 'hex')) }
    }
    store = new Corrupt(dir)
    await assert.rejects(() => store.open(), /round-trip mismatch/)
    store = null
    // a clean re-open overwrites the bad entry and completes
    await openStore()
    assert.equal(await store.getTx(id(1)), hexOf(8, 1))
    assert.equal(await store.getMeta('txsBinMigration'), 'done')
  })

  it('(e4) full verify catches a corrupted body BEYOND the first 50 entries (regression: sample-only verify would miss it and destroy the source)', async () => {
    await mk()
    const entries = []
    for (let i = 1; i <= 120; i++) entries.push([id(i), hexOf(12, i)]) // id(100..120) sort last, well past index 50
    await seedOld(entries)
    class CorruptLate extends PersistentStore {
      async _afterTxsBinCopy () { await this._txsBin.put(id(110), Buffer.from('deadbeefcafe', 'hex')) }
    }
    store = new CorruptLate(dir)
    await assert.rejects(() => store.open(), /round-trip mismatch/)
    store = null
    // flag must NOT be set and the old txs must NOT be deleted (Phase 2 never ran)
    const { Level } = await import('level')
    const raw = new Level(join(dir, 'bridge.db'), { valueEncoding: 'utf8' })
    await raw.open()
    const txsSub = raw.sublevel('txs', { valueEncoding: 'utf8' })
    const metaSub = raw.sublevel('meta', { valueEncoding: 'json' })
    let n = 0; for await (const _k of txsSub.keys()) n++ // eslint-disable-line no-unused-vars
    const flag = await metaSub.get('txsBinMigration').catch(() => null)
    await raw.close()
    assert.equal(n, 120, 'old txs retained because migration was not marked done')
    assert.notEqual(flag, 'done')
    // a clean reopen overwrites the bad entry and completes
    await openStore()
    assert.equal(await store.getTx(id(110)), hexOf(12, 110))
    assert.equal(await store.getMeta('txsBinMigration'), 'done')
  })

  it('(e3) invalid stored hex fails the migration, is not copied, old data kept', async () => {
    await mk()
    await seedOld([[id(1), hexOf(8, 1)], [id(2), 'not-hex!']])
    store = new PersistentStore(dir)
    await assert.rejects(() => store.open(), /not valid hex/)
    store = null
    const { Level } = await import('level')
    const db = new Level(join(dir, 'bridge.db'), { valueEncoding: 'json' })
    await db.open()
    const old = db.sublevel('txs', { valueEncoding: 'utf8' })
    assert.equal(await old.get(id(2)), 'not-hex!')
    const bin = db.sublevel('txsBin', { valueEncoding: 'buffer' })
    assert.equal(await bin.get(id(2)).catch(() => undefined), undefined)
    const meta = db.sublevel('meta', { valueEncoding: 'json' })
    assert.equal(await meta.get('txsBinMigration').catch(() => undefined), undefined)
    await db.close()
  })

  it('(f) prune uses buffer length, respects protected set, touches only txsBin+txSeen', async () => {
    await mk(); await openStore()
    const T0 = 1_000_000_000_000
    const H = 3600000
    const put = async (c, bytes, ageH) => {
      await store.putTx(id(c), hexOf(bytes, 3))
      await store._txSeen.put(id(c), T0 - ageH * H)
    }
    await put('a', 10, 100) // old unconfirmed -> evict
    await put('b', 10, 100) // protected by utxo
    await put('c', 10, 1) // fresh
    await store.putUtxo({ txid: id('b'), vout: 0, satoshis: 1, scriptHex: '', address: 'a' })
    await store.confirmTx(id('c'), 'bh', 5)
    const snapSubs = () => dump([store._txBlock, store._txStatus, store._utxos, store._watched, store._headers, store._vheaders, store._paymentReceipts])
    const before = await snapSubs()
    const r = await store.pruneTxBodies({ now: T0, ...quiet })
    assert.equal(r.evicted, 1)
    assert.equal(r.reclaimedBytes, 10)
    assert.equal(r.remaining, 2)
    assert.equal(await store.getTx(id('a')), null)
    assert.equal(await store._txSeen.get(id('a')).catch(() => undefined), undefined)
    assert.ok(await store.getTx(id('b')))
    assert.ok(await store.getTx(id('c')))
    assert.equal(await snapSubs(), before)
    // byte cap uses real byte size (10 bytes each, not 20)
    const r2 = await store.pruneTxBodies({ now: T0, txsMaxBytes: 10, ...quiet })
    assert.equal(r2.evicted, 1) // c evicted; b protected stays
    assert.equal(r2.reclaimedBytes, 10)
  })

  it('(g) deleteTx removes txsBin and txSeen', async () => {
    await mk(); await openStore()
    await store.putTx(id(1), hexOf(5))
    await store.deleteTx(id(1))
    assert.equal(await store.getTx(id(1)), null)
    assert.equal(await count(store._txSeen), 0)
    assert.equal(await count(store._txsBin), 0)
  })

  it('(h) other sublevels are byte-identical across migration', async () => {
    await mk()
    await openStore()
    await store.putHeader({ height: 1, hash: 'h1', prevHash: 'h0' })
    await store.putUtxo({ txid: id(5), vout: 0, satoshis: 9, scriptHex: 'aa', address: 'a' })
    await store.putWatchedTx({ txid: id(6), address: '1A', direction: 'in', timestamp: 1 })
    await store.confirmTx(id(7), 'bh', 3)
    await store.putTx(id(8), hexOf(6)) // gives a txSeen
    await closeStore()
    // revert to the legacy shape
    await openStore()
    await store._txs.put(id(8), hexOf(6))
    await store._txsBin.del(id(8))
    await store._meta.del('txsBinMigration')
    await store._meta.del('txsOldDeleted')
    const subs = () => [store._headers, store._utxos, store._watched, store._txBlock, store._paymentReceipts, store._hashIndex, store._txStatus, store._txSeen]
    const before = await dump(subs())
    await closeStore()
    await openStore()
    assert.equal(await dump(subs()), before)
    assert.equal(await store.getTx(id(8)), hexOf(6))
  })

  it('(i) hasTx works', async () => {
    await mk(); await openStore()
    await store.putTx(id(1), hexOf(4))
    assert.equal(await store.hasTx(id(1)), true)
    assert.equal(await store.hasTx(id(2)), false)
    const ids = []
    for await (const k of store.listTxIds()) ids.push(k)
    assert.deepEqual(ids, [id(1)])
  })

  it('(j) getTx missing returns null', async () => {
    await mk(); await openStore()
    assert.equal(await store.getTx(id('nope')), null)
  })
})
