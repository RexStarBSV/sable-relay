import { test } from 'node:test'
import assert from 'node:assert/strict'
import { TxConfirmer } from '../lib/tx-confirmer.js'

const tx = (n) => String(n).padStart(64, '0')
const BH = 'ab'.repeat(32)

function mk (ids, provider, pre = {}, perPoll = 25) {
  const blocks = new Map(Object.entries(pre))
  const calls = []
  const store = {
    async * listTxIds () { for (const i of ids) yield i },
    async getTxBlock (t) { return blocks.get(t) || null },
    async confirmTx (t, h, ht, p) { calls.push([t, h, ht, p]); blocks.set(t, { blockHash: h, height: ht }) }
  }
  const providerFetch = async (url) => provider(url)
  const c = new TxConfirmer({ store, providerFetch, providerBase: 'http://x/v1/bsv/main/', perPoll })
  return { c, store, calls }
}
const ok = (j) => ({ ok: true, json: async () => j })

test('confirms a tx the provider reports in a block', async () => {
  const { c, store, calls } = mk([tx(1)], () => ok({ blockhash: BH.toUpperCase(), blockheight: 900, confirmations: 3 }))
  assert.equal(await c.cycle(), 1)
  assert.deepEqual(calls[0], [tx(1), BH, 900, null])
  assert.equal((await store.getTxBlock(tx(1))).height, 900)
})

test('leaves unconfirmed txs alone', async () => {
  const a = mk([tx(1)], () => ok({ confirmations: 0 }))
  assert.equal(await a.c.cycle(), 0)
  const b = mk([tx(1)], () => ok({ blockhash: BH, blockheight: 5, confirmations: 0 }))
  await b.c.cycle()
  assert.equal(a.calls.length + b.calls.length, 0)
})

test('skips already-confirmed txs', async () => {
  let n = 0
  const { c, calls } = mk([tx(1)], () => { n++; return ok({}) }, { [tx(1)]: { height: 1 } })
  await c.cycle()
  assert.equal(n, 0)
  assert.equal(calls.length, 0)
})

test('respects perPoll', async () => {
  let n = 0
  const { c, calls } = mk([tx(1), tx(2), tx(3), tx(4)], () => { n++; return ok({ blockhash: BH, blockheight: 7, confirmations: 1 }) }, {}, 2)
  await c.cycle()
  assert.equal(n, 2)
  assert.equal(calls.length, 2)
})

test('provider errors do not throw or confirm', async () => {
  const a = mk([tx(1)], () => { throw new Error('tor down') })
  assert.equal(await a.c.cycle(), 0)
  const b = mk([tx(1)], () => ({ ok: false, status: 404 }))
  assert.equal(await b.c.cycle(), 0)
  assert.equal(a.calls.length + b.calls.length, 0)
})

test('backs off a persistently-failing provider instead of hammering it', async () => {
  let calls = 0
  const { c } = mk([tx(1), tx(2), tx(3), tx(4), tx(5)], () => { calls++; throw new Error('403') }, {}, 25)
  assert.equal(await c.cycle(), 0)
  assert.ok(calls <= 9, `cycle gives up early, not all 5 txs (got ${calls} calls)`) // <= 3 txs x 3 retries
  const before = calls
  assert.equal(await c.cycle(), 0) // next cycle is skipped (backing off)
  assert.equal(calls, before, 'the backed-off cycle does not call the provider at all')
})

test('retries on a fresh Tor circuit when the first attempt fails (e.g. a blocked 403 exit)', async () => {
  const seen = []
  const store = {
    async * listTxIds () { yield tx(1) },
    async getTxBlock () { return null },
    async confirmTx () {}
  }
  // First attempt carries no circuit tag (cached circuit) and 403s; a retry forces a fresh circuit and succeeds.
  const providerFetch = async (url, init) => {
    seen.push(init && init.circuit)
    if (!init || !init.circuit) return { ok: false, status: 403 }
    return ok({ blockhash: BH, blockheight: 42, confirmations: 1 })
  }
  const c = new TxConfirmer({ store, providerFetch, providerBase: 'http://x/v1/bsv/main/' })
  assert.equal(await c.cycle(), 1)
  assert.equal(seen[0], undefined, 'first attempt uses the cached circuit (no tag)')
  assert.ok(seen[1] && seen[1].startsWith('confirm-'), 'the retry forces a fresh circuit')
})
