import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { inproc } from './helpers/inproc.js'
import { buildPayment, userTx, makeTracker, payerPub, bridgeWif, bridgeKey } from './helpers/pay-fixtures.js'
import { payRig } from './helpers/pay-rig.js'
import { arcSays, arcAccepts, offline } from './helpers/net-mock.js'
import * as core from '../lib/broadcast-core.js'
import * as statusServer from '../lib/status-server.js'
import { runSweep } from '../lib/payment-sweep.js'

/**
 * Fix round 2 (re-check of the BRC fix round 1, 2026-11-24): R1 to R5 and the nits.
 * New exports are reached through namespace imports so each test fails on its own against the old code.
 */
const realFetch = globalThis.fetch
const origError = console.error
const origLog = console.log
let net = arcAccepts
let cleanups = []
afterEach(async () => {
  globalThis.fetch = realFetch
  console.error = origError
  console.log = origLog
  net = arcAccepts
  if (core.configureUpstream) core.configureUpstream({})
  for (const f of cleanups) await f()
  cleanups = []
})
const quiet = () => { console.error = () => {}; console.log = () => {}; globalThis.fetch = async (u, init) => net(String(u), init) }
async function rig (o = {}) {
  quiet()
  const r = await payRig({ ...o, config: { payments: { arcPollAttempts: 1, arcPollIntervalMs: 0 }, ...(o.config || {}) } })
  cleanups.push(() => r.close())
  return r
}
const utx = userTx(1)
const postTx = (server, headers = {}, tx = utx.toHex(), path = '/v1/tx') => inproc(server, {
  method: 'POST', url: path, headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify({ rawTx: tx })
})
const trackerFor = (p) => makeTracker({ [p.height]: p.root })
const job = { txid: 'ab'.repeat(32), rawHex: '01000000' }
const relay = () => { const c = []; return { c, txRelay: { broadcastTx: () => 0, confirmTx: (...a) => c.push(a) } } }
const fast = { pollAttempts: 1, pollIntervalMs: 0 }

describe('R1: a definite ARC no is final', () => {
  for (const st of ['DOUBLE_SPEND_ATTEMPTED', 'REJECTED']) {
    it(`strongBroadcast: ARC says ${st}, WhatsOnChain would say 200 -> not accepted, WoC never asked`, async () => {
      quiet()
      const log = []
      net = arcSays(st, log, 200)
      const r = await core.strongBroadcast({ txRelay: null, bsvNodeClient: null }, job, fast)
      assert.equal(r.accepted, false)
      assert.equal(r.arcStatus, st)
      assert.equal(log.some(l => l.url.includes('whatsonchain')), false)
    })
  }
  it('strongBroadcast: an ARC error code (HTTP 465) with a WoC 200 -> not accepted', async () => {
    quiet()
    net = arcSays('REJECTED', [], 200, 465)
    assert.equal((await core.strongBroadcast({ txRelay: null, bsvNodeClient: null }, job, fast)).accepted, false)
  })
  it('a whole payment: ARC refuses, WoC says 200 -> 402, no accepted record, arcStatus recorded (nit)', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p) })
    net = arcSays('DOUBLE_SPEND_ATTEMPTED', [], 200)
    const res = await postTx(r.server, p.headers)
    assert.equal(res.status, 402, res.text)
    assert.equal(res.json().error, 'payment_not_accepted')
    const rec = await r.store.getReceiveRecord(p.txid, 0)
    assert.equal(rec.state, 'not-broadcast')
    assert.equal(rec.arcStatus, 'DOUBLE_SPEND_ATTEMPTED')
  })
})

describe('strongBroadcast, arcTxStatus, networkLiveness: unit tests', () => {
  it('strongBroadcast: ACCEPTED, SEEN and MINED count; WoC 200 counts when ARC is down', async () => {
    quiet()
    for (const st of ['ACCEPTED_BY_NETWORK', 'SEEN_ON_NETWORK', 'MINED']) {
      net = arcSays(st)
      assert.equal((await core.strongBroadcast({ txRelay: null, bsvNodeClient: null }, job, fast)).accepted, true)
    }
    net = arcSays(null, [], 200)
    const r = await core.strongBroadcast({ txRelay: null, bsvNodeClient: null }, job, fast)
    assert.deepEqual([r.accepted, r.source], [true, 'woc'])
  })
  it('strongBroadcast: SENT_TO_NETWORK alone is not accepted; it is when the poll later shows ACCEPTED', async () => {
    quiet()
    net = arcSays('SENT_TO_NETWORK')
    assert.equal((await core.strongBroadcast({ txRelay: null, bsvNodeClient: null }, job, fast)).accepted, false)
    net = arcSays((txid, kind) => kind === 'post' ? 'SENT_TO_NETWORK' : 'ACCEPTED_BY_NETWORK')
    assert.equal((await core.strongBroadcast({ txRelay: null, bsvNodeClient: null }, job, fast)).accepted, true)
  })
  it('strongBroadcast: a weak answer that turns DOUBLE_SPEND_ATTEMPTED in the poll is not accepted', async () => {
    quiet()
    net = arcSays((txid, kind) => kind === 'post' ? 'SENT_TO_NETWORK' : 'DOUBLE_SPEND_ATTEMPTED')
    const r = await core.strongBroadcast({ txRelay: null, bsvNodeClient: null }, job, { pollAttempts: 3, pollIntervalMs: 0 })
    assert.deepEqual([r.accepted, r.arcStatus], [false, 'DOUBLE_SPEND_ATTEMPTED'])
  })
  it('strongBroadcast: everything offline is not accepted; a P2P node asking never counts', async () => {
    quiet()
    net = offline
    const asked = []
    const r = await core.strongBroadcast({ txRelay: null, bsvNodeClient: { connectedCount: 3, broadcastTxAndWait: async (h) => { asked.push(h) } } }, job, fast)
    assert.equal(r.accepted, false)
    assert.equal(asked.length, 1)
  })
  it('nit: the mesh is told "confirmed" only after strongBroadcast accepts', async () => {
    quiet()
    const a = relay()
    net = arcSays('SENT_TO_NETWORK')
    assert.equal((await core.strongBroadcast({ txRelay: a.txRelay, bsvNodeClient: null }, job, fast)).accepted, false)
    assert.equal(a.c.length, 0)
    const b = relay()
    net = arcAccepts
    assert.equal((await core.strongBroadcast({ txRelay: b.txRelay, bsvNodeClient: null }, job, fast)).accepted, true)
    assert.equal(b.c.length, 1)
    assert.equal(b.c[0][0], job.txid)
  })
  it('arcTxStatus: the status, or null (404, exception, no txStatus)', async () => {
    quiet()
    net = arcSays('MINED')
    assert.equal(await core.arcTxStatus(job.txid), 'MINED')
    net = arcSays(null)
    assert.equal(await core.arcTxStatus(job.txid), null)
    net = offline
    assert.equal(await core.arcTxStatus(job.txid), null)
  })
  it('networkLiveness: alive, dead (WoC not asked), unknown, and alive by WoC when ARC cannot say', async () => {
    quiet()
    net = arcSays('SEEN_ON_NETWORK')
    assert.equal(await core.networkLiveness(job.txid), 'alive')
    const log = []
    net = arcSays('REJECTED', log, 200)
    assert.equal(await core.networkLiveness(job.txid), 'dead')
    assert.equal(log.some(l => l.url.includes('whatsonchain')), false)
    net = arcSays(null, [], 'down')
    assert.equal(await core.networkLiveness(job.txid), 'unknown')
    net = arcSays(null, [], 200)
    assert.equal(await core.networkLiveness(job.txid), 'alive')
  })
})

describe('R3: ARC, WhatsOnChain and the network are configurable', () => {
  it('defaults equal today\'s mainnet values', () => {
    assert.deepEqual(core.resolveUpstream({}), { network: 'main', arcBaseUrl: 'https://arc.gorillapool.io', wocBaseUrl: 'https://api.whatsonchain.com/v1/bsv/main', allowInsecure: false })
  })
  it('a regtest config points ARC at a local endpoint and the calls go there, with no WhatsOnChain', async () => {
    quiet()
    const urls = []
    globalThis.fetch = async (u, init = {}) => { urls.push(`${(init.method || 'GET')} ${u}`); return { ok: true, status: 200, json: async () => ({ txStatus: 'ACCEPTED_BY_NETWORK' }), text: async () => '' } }
    core.configureUpstream({ upstream: { network: 'regtest', arcBaseUrl: 'http://127.0.0.1:19090/' } })
    const r = await core.strongBroadcast({ txRelay: null, bsvNodeClient: null }, job, fast)
    assert.equal(r.accepted, true)
    assert.deepEqual(urls, ['POST http://127.0.0.1:19090/v1/tx'])
    urls.length = 0
    assert.equal(await core.networkLiveness(job.txid), 'alive')
    assert.deepEqual(urls, [`GET http://127.0.0.1:19090/v1/tx/${job.txid}`])
  })
  it('regtest with no ARC and no WoC contacts nothing and accepts nothing', async () => {
    quiet()
    const urls = []
    globalThis.fetch = async (u) => { urls.push(u); throw new Error('no network') }
    core.configureUpstream({ upstream: { network: 'regtest' } })
    assert.equal((await core.strongBroadcast({ txRelay: null, bsvNodeClient: null }, job, fast)).accepted, false)
    assert.equal(await core.networkLiveness(job.txid), 'unknown')
    assert.deepEqual(urls, [])
  })
  it('a custom WoC base URL is used, and a bad network or URL stops the start', async () => {
    quiet()
    const urls = []
    globalThis.fetch = async (u) => { urls.push(String(u)); return { ok: false, status: 404, json: async () => ({}), text: async () => '' } }
    core.configureUpstream({ upstream: { network: 'test', arcBaseUrl: 'http://127.0.0.1:1', wocBaseUrl: 'http://127.0.0.1:2/v1/bsv/test' } })
    await core.networkLiveness(job.txid)
    assert.ok(urls.some(u => u.startsWith('http://127.0.0.1:2/v1/bsv/test/tx/hash/')))
    assert.throws(() => core.resolveUpstream({ upstream: { network: 'mainnet' } }), /network/)
    assert.throws(() => core.resolveUpstream({ upstream: { arcBaseUrl: 'ftp://x' } }), /arcBaseUrl/)
  })
})

describe('R2: sweep abandon', () => {
  const config = { wif: bridgeWif, pubkeyHex: bridgeKey.toPublicKey().toString() }
  const recordOf = (p, extra = {}) => ({
    txid: p.txid, vout: p.vout, scheme: 'brc121', satoshis: p.tx.outputs[p.vout].satoshis,
    senderIdentityKey: payerPub, derivationPrefix: p.nonce, derivationSuffix: p.suffix,
    routeKey: 'POST:/v1/tx', rawHex: p.tx.toHex(), state: 'accepted', createdAt: Date.now(), sweptTxid: null, ...extra
  })
  async function stuck (n = 2) {
    const r = await rig()
    const ps = []
    for (let i = 0; i < n; i++) { const p = await buildPayment({ sats: 1500 + i }); ps.push(p); await r.store.putReceiveRecord(recordOf(p)) }
    const first = await runSweep({ config, store: r.store, checkLive: async () => 'alive', broadcast: async () => false })
    return { r, ps, first }
  }
  it('a sweep that DID propagate is recorded as swept with its output in utxos; no new sweep is built', async () => {
    const { r, ps, first } = await stuck()
    const sent = []
    const out = await runSweep({ config, store: r.store, checkLive: async (t) => t === first.txid ? 'alive' : 'unknown', abandon: true, broadcast: async (j) => { sent.push(j); return true } })
    assert.equal(sent.length, 0)
    assert.equal(out.swept, 0)
    assert.deepEqual(out.abandon.recordedSwept, [first.txid])
    for (const p of ps) assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'swept')
    const utxos = await r.store.getUnspentUtxos()
    assert.equal(utxos.length, 1)
    assert.equal(utxos[0].txid, first.txid)
  })
  it('a dead sweep releases its records to accepted, and still builds nothing in the same job', async () => {
    const { r, ps, first } = await stuck()
    const sent = []
    const out = await runSweep({ config, store: r.store, checkLive: async () => 'dead', abandon: true, broadcast: async (j) => { sent.push(j); return true } })
    assert.equal(sent.length, 0)
    assert.deepEqual(out.abandon.released, [first.txid])
    for (const p of ps) assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'accepted')
  })
  it('an unknown sweep is refused with a clear message and its records stay sweeping', async () => {
    const { r, ps, first } = await stuck()
    const logs = []
    const out = await runSweep({ config, store: r.store, checkLive: async () => 'unknown', abandon: true, log: (t, m) => logs.push(m), broadcast: async () => { throw new Error('must not broadcast') } })
    assert.deepEqual(out.abandon.refused, [first.txid])
    assert.ok(logs.some(m => /Cannot abandon sweep/.test(m) && /double spend/.test(m)))
    for (const p of ps) assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'sweeping')
  })
})

describe('R4: liveness before the cap, bounded and parallel', () => {
  const config = { wif: bridgeWif, pubkeyHex: bridgeKey.toPublicKey().toString() }
  const recordOf = (p, extra = {}) => ({
    txid: p.txid, vout: p.vout, scheme: 'brc121', satoshis: p.tx.outputs[p.vout].satoshis,
    senderIdentityKey: payerPub, derivationPrefix: p.nonce, derivationSuffix: p.suffix,
    routeKey: 'POST:/v1/tx', rawHex: p.tx.toHex(), state: 'accepted', sweptTxid: null, ...extra
  })
  async function seed (r, n, base = 1000) {
    const ps = []
    for (let i = 0; i < n; i++) { const p = await buildPayment({ sats: 1500 + i + base }); ps.push(p); await r.store.putReceiveRecord(recordOf(p, { createdAt: base + i })) }
    return ps
  }
  it('records the network cannot vouch for do not take slots from newer live coins (filter first, then cap)', async () => {
    const r = await rig()
    const old = await seed(r, 3, 1000)
    const live = await seed(r, 2, 5000)
    const unknown = new Set(old.map(p => p.txid))
    const sent = []
    const out = await runSweep({ config, store: r.store, maxInputs: 2, checkLive: async (t) => unknown.has(t) ? 'unknown' : 'alive', broadcast: async (j) => { sent.push(j); return true } })
    assert.equal(out.swept, 2)
    for (const p of live) assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'swept')
    for (const p of old) assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'accepted')
  })
  it('checks run in parallel batches of at most 10', async () => {
    const r = await rig()
    await seed(r, 25)
    let now = 0
    let peak = 0
    const out = await runSweep({ config, store: r.store, maxInputs: 200, checkLive: async () => { now++; peak = Math.max(peak, now); await new Promise(x => setTimeout(x, 15)); now--; return 'alive' }, broadcast: async () => true })
    assert.equal(out.swept, 25)
    assert.ok(peak > 1 && peak <= 10, 'peak in flight was ' + peak)
  })
  it('an overall deadline ends the checks (a check that never answers does not hang the run)', { timeout: 8000 }, async () => {
    const r = await rig()
    await seed(r, 3)
    const out = await runSweep({ config, store: r.store, livenessDeadlineMs: 100, checkLive: () => new Promise(() => {}), broadcast: async () => { throw new Error('no') } })
    assert.equal(out.swept, 0)
  })
  it('records stuck unknown are checked after the others in the next run (rotated)', async () => {
    const r = await rig()
    const old = await seed(r, 2, 1000)
    const fresh = await seed(r, 1, 9000)
    await runSweep({ config, store: r.store, checkLive: async (t) => fresh[0].txid === t ? 'unknown' : 'unknown', broadcast: async () => true })
    await seed(r, 1, 20000) // a new coin arrives
    const order = []
    await runSweep({ config, store: r.store, maxInputs: 1, livenessConcurrency: 1, checkLive: async (t) => { order.push(t); return 'alive' }, broadcast: async () => true })
    assert.equal(order.length, 1) // the never-unknown newest coin went first and filled the cap
    assert.ok(!old.some(p => p.txid === order[0]) && !fresh.some(p => p.txid === order[0]))
  })
})

describe('R5: the hourly cleanup re-reads under the key lock', () => {
  const stale = Date.now() - 3600_000
  it('a stale claim that becomes a receipt while the cleanup waits is never deleted', async () => {
    const r = await rig()
    const key = 'u!' + 'c1'.repeat(32)
    await r.store._paymentReceipts.put(key, { status: 'claimed', createdAt: stale })
    await r.store._withLocks([key], async () => {
      const done = r.store.cleanupStaleClaims()
      await new Promise(x => setTimeout(x, 30))
      await r.store._paymentReceipts.put(key, { status: 'receipt', createdAt: stale })
      r._done = done
    })
    await r._done
    assert.equal((await r.store._paymentReceipts.get(key)).status, 'receipt')
  })
  it('an outpoint claim taken over by another payment is not deleted', async () => {
    const r = await rig()
    const ikey = 'i!' + 'd2'.repeat(32) + ':0'
    await r.store._paymentReceipts.put(ikey, { txid: 'e3'.repeat(32), createdAt: stale })
    const yid = 'f4'.repeat(32)
    await r.store._withLocks([ikey], async () => {
      const done = r.store.cleanupStaleClaims()
      await new Promise(x => setTimeout(x, 30))
      await r.store._paymentReceipts.put(`u!${yid}`, { status: 'claimed', createdAt: Date.now() })
      await r.store._paymentReceipts.put(ikey, { txid: yid, createdAt: Date.now() })
      r._done = done
    })
    await r._done
    assert.equal((await r.store._paymentReceipts.get(ikey)).txid, yid)
  })
  it('a truly stale claim and its outpoint claim are still removed', async () => {
    const r = await rig()
    const id = '0a'.repeat(32)
    await r.store._paymentReceipts.put(`u!${id}`, { status: 'claimed', createdAt: stale })
    await r.store._paymentReceipts.put(`i!${'0b'.repeat(32)}:1`, { txid: id, createdAt: stale })
    await r.store.cleanupStaleClaims()
    assert.equal(await r.store._paymentReceipts.get(`u!${id}`), undefined)
    assert.equal(await r.store._paymentReceipts.get(`i!${'0b'.repeat(32)}:1`), undefined)
  })
})

describe('nits', () => {
  it('N6: POST /v1/t%78 is served as /v1/tx (priced and served together), never charged then 404', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p) })
    const res = await postTx(r.server, p.headers, utx.toHex(), '/v1/t%78')
    assert.notEqual(res.status, 404)
    assert.equal(res.status, 200, res.text)
    assert.equal(res.json().txid, utx.id('hex'))
  })
  it('outpoint claims are taken after signature verification: an unsigned fake claims nothing, even while validate runs', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p) })
    const v = r.server._paymentVerifier
    const orig = v.validate.bind(v)
    let during = null
    v.validate = async (sub) => { during = (await r.store._paymentReceipts.get(`u!${sub.txid}`)) ?? null; return orig(sub) }
    const res = await postTx(r.server, p.headers)
    assert.equal(res.status, 200, res.text)
    assert.equal(during, null, 'no claim existed while the signatures were being checked')
    assert.equal((await r.store._paymentReceipts.get(`u!${p.txid}`)).status, 'receipt')
  })
  it('the onion peek bucket is configurable (payments.peekPerMinute / peekBurst); default is about 1 per second', () => {
    const def = statusServer.makePeekBucket({})
    let n = 0
    while (def.take('s') && n < 100) n++
    assert.equal(n, 10)
    const big = statusServer.makePeekBucket({ payments: { peekPerMinute: 600, peekBurst: 40 } })
    n = 0
    while (big.take('s') && n < 100) n++
    assert.equal(n, 40)
  })
})
