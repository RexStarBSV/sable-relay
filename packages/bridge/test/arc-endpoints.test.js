import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { ARC } from '@bsv/sdk'
import { StatusServer } from '../lib/status-server.js'
import { PersistentStore } from '../lib/persistent-store.js'
import { readRawBody } from '../lib/arc-endpoints.js'
import { chainFixture, realTx } from './helpers/block-fixtures.js'
import { inproc, sdkHttpClient } from './helpers/inproc.js'

const realFetch = globalThis.fetch
const origError = console.error
let cleanup = []
afterEach(async () => {
  globalThis.fetch = realFetch
  console.error = origError
  for (const f of cleanup) await f()
  cleanup = []
})

/** global fetch (upstream ARC / WoC) always throws: no test touches the network. */
function offline () { globalThis.fetch = async (u) => { throw new Error('offline: ' + u) } }

function build ({ config = {}, p2p = 'ok', seen = false, store = null } = {}) {
  console.error = () => {}
  offline()
  const t = { p2p: [], relay: [], confirm: [], put: [], spent: [] }
  const server = new StatusServer({
    config: { statusSecret: 's3cret', ...config },
    store: store || {
      putTx: async (id, hex) => { t.put.push([id, hex]) },
      markInputSpent: async (...a) => { t.spent.push(a) },
      getTxBlock: async () => null,
      getTxStatus: async () => null,
      getTx: async () => null
    },
    txRelay: {
      mempool: new Map(),
      broadcastTx: (id, hex) => { t.relay.push([id, hex]); return 3 },
      confirmTx: (...a) => { t.confirm.push(a) },
      getConfirmations: () => ({ bridges: t.confirm.length, totalBsvPeers: 0, confirmations: [] })
    },
    bsvNodeClient: {
      connectedCount: p2p === 'none' ? 0 : 4,
      on () {},
      hasSeenOnNetwork: () => seen,
      broadcastTxAndWait: async (hex) => { t.p2p.push(hex); if (p2p !== 'ok') throw new Error('nobody asked') }
    }
  })
  return { server, t }
}

const post = (server, path, body, headers = {}, remoteAddress) => inproc(server, { method: 'POST', url: path, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer s3cret', ...headers }, body: typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body), remoteAddress })

describe('ARC-shaped routes', async () => {
  const fx = await chainFixture()
  const childHex = fx.child.toHex()
  const childId = fx.child.id('hex')

  it('POST /v1/tx: raw hex in JSON, success body shape', async () => {
    const { server, t } = build()
    const r = await post(server, '/v1/tx', { rawTx: childHex })
    assert.equal(r.status, 200)
    const b = r.json()
    assert.equal(b.status, 200)
    assert.equal(b.title, 'OK')
    assert.equal(b.txid, childId)
    assert.equal(b.txStatus, 'SENT_TO_NETWORK')
    assert.match(b.extraInfo, /source=p2p meshPeers=3 format=raw/)
    assert.equal(t.p2p[0], childHex)
    assert.deepEqual(t.put[0], [childId, childHex])
    assert.equal(t.spent.length, 1) // inputs marked spent only after acceptance
  })

  it('POST /v1/tx: EF, BEEF, Atomic BEEF, as JSON hex, octet-stream and text/plain', async () => {
    for (const [name, hex] of [['ef', fx.child.toHexEF()], ['beef', fx.child.toHexBEEF()], ['atomic', fx.child.toHexAtomicBEEF ? fx.child.toHexAtomicBEEF() : Buffer.from(fx.child.toAtomicBEEF()).toString('hex')]]) {
      const { server, t } = build()
      let r = await post(server, '/v1/tx', { rawTx: hex })
      assert.equal(r.status, 200, name)
      assert.equal(r.json().txid, childId, name)
      assert.equal(t.p2p.at(-1), childHex, name) // always relayed as the raw transaction
      const bin = build()
      r = await post(bin.server, '/v1/tx', Buffer.from(hex, 'hex'), { 'Content-Type': 'application/octet-stream' })
      assert.equal(r.json().txid, childId, name)
      const txt = build()
      r = await post(txt.server, '/v1/tx', hex, { 'Content-Type': 'text/plain' })
      assert.equal(r.json().txid, childId, name)
    }
  })

  it('a BEEF relays its unmined ancestor first, then the subject, and not the mined one', async () => {
    const { server, t } = build()
    await post(server, '/v1/tx', { rawTx: fx.child.toHexBEEF() })
    assert.deepEqual(t.p2p, [fx.parent.toHex(), childHex])
    assert.match((await post(build().server, '/v1/tx', { rawTx: fx.child.toHexBEEF() })).json().extraInfo, /ancestors=1/)
  })

  it('txStatus: SEEN_ON_NETWORK when a node has seen it, ACCEPTED_BY_NETWORK via WoC', async () => {
    let r = await post(build({ seen: true }).server, '/v1/tx', { rawTx: childHex })
    assert.equal(r.json().txStatus, 'SEEN_ON_NETWORK')
    const { server } = build({ p2p: 'none' })
    globalThis.fetch = async (u) => {
      if (String(u).endsWith('/tx/raw')) return { ok: true, status: 200, json: async () => ({}), text: async () => '' }
      throw new Error('offline')
    }
    r = await post(server, '/v1/tx', { rawTx: childHex })
    assert.equal(r.json().txStatus, 'ACCEPTED_BY_NETWORK')
  })

  it('answers 503, never 2xx, when no path accepted; stores nothing and marks nothing spent', async () => {
    const { server, t } = build({ p2p: 'fail' })
    const r = await post(server, '/v1/tx', { rawTx: childHex })
    assert.equal(r.status, 503)
    const b = r.json()
    assert.equal(b.status, 503)
    assert.equal(b.txid, childId)
    assert.deepEqual(t.put, [])
    assert.deepEqual(t.spent, [])
  })

  it('error answers: 400, 413, 461, 468', async () => {
    const { server } = build({ config: { arc: { maxBodyBytes: 2000 } } })
    assert.equal((await post(server, '/v1/tx', 'not json at all')).status, 400)
    assert.equal((await post(server, '/v1/tx', { nothing: 1 })).status, 400)
    assert.equal((await post(server, '/v1/tx', { rawTx: 'zz' })).status, 400)
    assert.equal((await post(server, '/v1/tx', { rawTx: 'deadbeef' })).status, 461)
    assert.equal((await post(server, '/v1/tx', { rawTx: childHex + '00' })).status, 461)
    const beef = fx.child.toHexBEEF()
    const r468 = await post(server, '/v1/tx', { rawTx: beef.slice(0, beef.length - 14) })
    assert.equal(r468.status, 468)
    assert.equal((await post(server, '/v1/tx', { rawTx: 'aa'.repeat(3000) })).status, 413)
    assert.equal(r468.json().title, 'Invalid BEEF')
  })

  it('arc.verifyBeef = spv: a BUMP root contradicting the validated header gives 469; unknown heights pass and are noted', async () => {
    const tracker = {
      isValidRootForHeight: async (root, height) => { if (height === 500) return false; throw Object.assign(new Error('x'), { code: 'UNKNOWN_HEIGHT' }) }
    }
    console.error = () => {}
    offline()
    const mk = (hdr) => new StatusServer({ config: { statusSecret: 's3cret', arc: { verifyBeef: 'spv' } }, chainTracker: hdr, txRelay: null, bsvNodeClient: { connectedCount: 1, on () {}, broadcastTxAndWait: async () => {} } })
    assert.equal((await post(mk(tracker), '/v1/tx', { rawTx: fx.child.toHexBEEF() })).status, 469)
    const unknown = { isValidRootForHeight: async () => { throw Object.assign(new Error('x'), { code: 'UNKNOWN_HEIGHT' }) } }
    const r = await post(mk(unknown), '/v1/tx', { rawTx: fx.child.toHexBEEF() })
    assert.equal(r.status, 200)
    assert.match(r.json().extraInfo, /rootsUnchecked=1/)
  })

  it('callback headers are ignored and noted', async () => {
    const { server } = build()
    const r = await post(server, '/v1/tx', { rawTx: childHex }, { 'X-CallbackUrl': 'http://169.254.169.254/x', 'X-CallbackToken': 't' })
    assert.equal(r.status, 200)
    assert.match(r.json().extraInfo, /callbacks=unsupported/)
  })

  it('POST /v1/txs: array answer, batch cap, bad item', async () => {
    const { server } = build({ config: { arc: { maxBatch: 2 } } })
    const r = await post(server, '/v1/txs', [{ rawTx: childHex }, { rawTx: 'zz' }])
    assert.equal(r.status, 200)
    const arr = r.json()
    assert.equal(arr[0].txid, childId)
    assert.equal(arr[1].status, 400)
    assert.equal((await post(server, '/v1/txs', [{ rawTx: childHex }, { rawTx: childHex }, { rawTx: childHex }])).status, 413)
    assert.equal((await post(server, '/v1/txs', [])).status, 400)
  })

  it('GET /v1/policy and GET /v1/tx/:txid (unknown 404, relayed, mined with a BUMP)', async () => {
    const { server } = build()
    const pol = (await inproc(server, { url: '/v1/policy' })).json()
    assert.equal(pol.policy.maxtxsizepolicy, 4194304)
    assert.equal(pol.policy.miningFee.satoshis, 1)
    assert.equal((await inproc(server, { url: `/v1/tx/${childId}` })).status, 404)
    await post(server, '/v1/tx', { rawTx: childHex })
    const st = (await inproc(server, { url: `/v1/tx/${childId}` })).json()
    assert.equal(st.txid, childId)
    assert.equal(st.txStatus, 'ACCEPTED_BY_NETWORK')

    const dir = await mkdtemp(join(tmpdir(), 'bridge-arc-'))
    const store = new PersistentStore(dir)
    await store.open()
    cleanup.push(async () => { await store.close(); await rm(dir, { recursive: true, force: true }) })
    const b2 = build({ store })
    await store.confirmTx(childId, 'cd'.repeat(32), 700000, { nodes: [], index: 0 })
    const mined = (await inproc(b2.server, { url: `/v1/tx/${childId}` })).json()
    assert.equal(mined.txStatus, 'MINED')
    assert.equal(mined.blockHeight, 700000)
    assert.ok(mined.merklePath.length > 0)
  })

  describe('access: default-on must not open free broadcast on a public bridge', () => {
    it('a public bridge (not loopback) refuses an unauthenticated POST /v1/tx and broadcasts nothing', async () => {
      const { server, t } = build()
      const r = await inproc(server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rawTx: childHex }) })
      assert.equal(r.status, 401)
      assert.deepEqual(t.p2p, [])
      assert.deepEqual(t.relay, [])
      const wrong = await post(server, '/v1/tx', { rawTx: childHex }, { Authorization: 'Bearer nope' })
      assert.equal(wrong.status, 401)
      const batch = await inproc(server, { method: 'POST', url: '/v1/txs', body: JSON.stringify([{ rawTx: childHex }]) })
      assert.equal(batch.status, 401)
      assert.deepEqual(t.p2p, [])
    })

    it('a public bridge with no status secret configured refuses everyone', async () => {
      const { server, t } = build({ config: { statusSecret: undefined } })
      const r = await post(server, '/v1/tx', { rawTx: childHex }, { Authorization: 'Bearer ' })
      assert.equal(r.status, 401)
      assert.deepEqual(t.p2p, [])
    })

    it('with the status secret it succeeds (the SDK ARC apiKey form)', async () => {
      const { server } = build()
      assert.equal((await post(server, '/v1/tx', { rawTx: childHex })).status, 200)
    })

    it('a loopback (personal mode) bridge serves it freely, as today', async () => {
      const { server } = build({ config: { statusBindAddress: '127.0.0.1' } })
      const r = await inproc(server, { method: 'POST', url: '/v1/tx', body: JSON.stringify({ rawTx: childHex }), headers: { 'Content-Type': 'application/json' } })
      assert.equal(r.status, 200)
    })

    it('arc.access = "auth-or-paid" keeps a loopback bridge closed too; "open" opens a public one', async () => {
      const a = build({ config: { statusBindAddress: '127.0.0.1', arc: { access: 'auth-or-paid' } } })
      assert.equal((await inproc(a.server, { method: 'POST', url: '/v1/tx', body: JSON.stringify({ rawTx: childHex }) })).status, 401)
      const o = build({ config: { arc: { access: 'open' } } })
      assert.equal((await inproc(o.server, { method: 'POST', url: '/v1/tx', body: JSON.stringify({ rawTx: childHex }), headers: { 'Content-Type': 'application/json' } })).status, 200)
    })

    it('a priced route: the payment gate answers 402 first, and /v1/txs is not offered (405) unauthenticated', async () => {
      const dir = await mkdtemp(join(tmpdir(), 'bridge-arc-'))
      const store = new PersistentStore(dir)
      await store.open()
      cleanup.push(async () => { await store.close(); await rm(dir, { recursive: true, force: true }) })
      const { server, t } = build({ store, config: { x402: { enabled: true, payTo: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', endpoints: { 'POST:/v1/tx': 1000 } } } })
      const r = await inproc(server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rawTx: childHex }) })
      assert.equal(r.status, 402)
      const batch = await inproc(server, { method: 'POST', url: '/v1/txs', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify([{ rawTx: childHex }]) })
      assert.equal(batch.status, 405)
      assert.deepEqual(t.p2p, [])
    })
  })

  it('arc.enabled = false turns every route off (404)', async () => {
    const { server } = build({ config: { arc: { enabled: false } } })
    assert.equal((await post(server, '/v1/tx', { rawTx: childHex })).status, 404)
    assert.equal((await inproc(server, { url: '/v1/policy' })).status, 404)
    assert.equal((await inproc(server, { url: `/v1/tx/${childId}` })).status, 404)
  })

  it('/status reports what the bridge offers (additive field)', async () => {
    const on = (await new StatusServer({ config: {} }).getStatus()).bridge.brc
    assert.deepEqual(on, { arc: true, chainTracker: false, spvFormats: true, payments: [], auth: ['secret'] }) // no tracker wired in this test
    const off = (await new StatusServer({ config: { arc: { enabled: false }, spv: { formats: false } } }).getStatus()).bridge.brc
    assert.deepEqual(off, { arc: false, chainTracker: false, spvFormats: false, payments: [], auth: ['secret'] })
  })

  it('rate limits per source address', async () => {
    const { server } = build({ config: { arc: { ratePerMinute: 30 } } })
    let limited = 0
    for (let i = 0; i < 20; i++) if ((await post(server, '/v1/tx', 'junk', {}, '198.51.100.7')).status === 429) limited++
    assert.ok(limited > 0)
  })

  it('readRawBody stops at the cap', async () => {
    const s = new PassThrough()
    const p = readRawBody(s, 10)
    s.write(Buffer.alloc(20))
    await assert.rejects(p, { status: 413 })
  })

  it('CORS: the wider header list is offered', async () => {
    // start() sets these on a real response; assert the source of truth through a started server on loopback
    const { server } = build({ config: { statusBindAddress: '127.0.0.1' } })
    server._port = 0
    await server.start()
    cleanup.push(() => server.stop())
    const port = server._server.address().port
    const r = await realFetch(`http://127.0.0.1:${port}/v1/policy`, { method: 'OPTIONS' })
    assert.match(r.headers.get('access-control-allow-headers'), /XDeployment-ID/)
    assert.match(r.headers.get('access-control-allow-headers'), /x-bsv-beef/)
    assert.match(r.headers.get('access-control-expose-headers'), /x-bsv-sats/)
  })

  describe('conformance with the real @bsv/sdk ARC class', () => {
    it('broadcast of a transaction with source transactions (sent as EF)', async () => {
      const { server, t } = build()
      const arc = new ARC('http://bridge.test', { apiKey: 's3cret', httpClient: sdkHttpClient(server) })
      const res = await arc.broadcast(fx.child)
      assert.equal(res.status, 'success', JSON.stringify(res))
      assert.equal(res.txid, childId)
      assert.match(res.message, /^SENT_TO_NETWORK /)
      assert.equal(t.p2p[0], childHex)
    })

    it('broadcast of a transaction without source transactions (SDK falls back to raw hex)', async () => {
      const { server } = build()
      const arc = new ARC('http://bridge.test', { apiKey: 's3cret', httpClient: sdkHttpClient(server) })
      const tx = realTx(21)
      const res = await arc.broadcast(tx)
      assert.equal(res.status, 'success')
      assert.equal(res.txid, tx.id('hex'))
    })

    it('broadcastMany returns the per-transaction bodies', async () => {
      const { server } = build()
      const arc = new ARC('http://bridge.test', { apiKey: 's3cret', httpClient: sdkHttpClient(server) })
      const res = await arc.broadcastMany([fx.child, realTx(22)])
      assert.equal(res.length, 2)
      assert.equal(res[0].txid, childId)
      assert.equal(res[0].txStatus, 'SENT_TO_NETWORK')
    })

    it('a failed broadcast comes back as status error with code 503', async () => {
      const { server } = build({ p2p: 'fail' })
      const arc = new ARC('http://bridge.test', { apiKey: 's3cret', httpClient: sdkHttpClient(server) })
      const res = await arc.broadcast(fx.child)
      assert.equal(res.status, 'error')
      assert.equal(res.code, '503')
      assert.equal(res.txid, childId)
      assert.match(res.description, /could not hand the transaction/)
    })

    it('without the API key a public bridge answers error 401; a loopback bridge does not need one', async () => {
      const pub = build()
      const noKey = new ARC('http://bridge.test', { httpClient: sdkHttpClient(pub.server) })
      const res = await noKey.broadcast(fx.child)
      assert.equal(res.status, 'error')
      assert.equal(res.code, '401')
      assert.deepEqual(pub.t.p2p, [])
      const loop = build({ config: { statusBindAddress: '127.0.0.1' } })
      const ok = await new ARC('http://bridge.test', { httpClient: sdkHttpClient(loop.server) }).broadcast(fx.child)
      assert.equal(ok.status, 'success')
    })
  })
})
