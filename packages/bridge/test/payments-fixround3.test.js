import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { inproc } from './helpers/inproc.js'
import { buildPayment, userTx, makeTracker } from './helpers/pay-fixtures.js'
import { payRig } from './helpers/pay-rig.js'
import { arcSays, arcAccepts } from './helpers/net-mock.js'
import * as core from '../lib/broadcast-core.js'

/** Fix round 3 (re-check of fix round 2, 2026-11-24): Q1, Q2, Q3, S5 and the replay nit. */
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
  core.configureUpstream({})
  for (const f of cleanups) await f()
  cleanups = []
})
async function rig (o = {}) {
  console.error = () => {}
  console.log = o.log || (() => {})
  globalThis.fetch = async (u, init) => net(String(u), init)
  const r = await payRig({ ...o, config: { payments: { arcPollAttempts: 1, arcPollIntervalMs: 0 }, ...(o.config || {}) } })
  cleanups.push(() => r.close())
  return r
}
const job = { txid: 'ab'.repeat(32), rawHex: '01000000' }
const fast = { pollAttempts: 1, pollIntervalMs: 0 }
const up = (u) => ({ upstream: u })

describe('Q1: a mainnet upstream must be https and public', () => {
  for (const [label, u] of [
    ['http ARC', { arcBaseUrl: 'http://arc.example.com' }],
    ['loopback ARC over https', { arcBaseUrl: 'https://127.0.0.1:9090' }],
    ['private 10.x', { arcBaseUrl: 'https://10.0.0.5:9090' }],
    ['private 192.168.x', { wocBaseUrl: 'https://192.168.1.2' }],
    ['link-local', { arcBaseUrl: 'https://169.254.169.254' }],
    ['localhost', { arcBaseUrl: 'https://localhost:9090' }],
    ['IPv6 loopback', { arcBaseUrl: 'https://[::1]:9090' }],
    ['IPv4-mapped private', { arcBaseUrl: 'https://[::ffff:10.1.2.3]' }]
  ]) {
    it(`refuses ${label} on network main`, () => {
      assert.throws(() => core.resolveUpstream(up({ network: 'main', ...u })), /main/)
      assert.throws(() => core.resolveUpstream(up(u)), /main/) // main is the default
    })
  }
  it('allows them with upstream.allowInsecure, a public https host, and any URL on regtest', () => {
    assert.doesNotThrow(() => core.resolveUpstream(up({ arcBaseUrl: 'http://127.0.0.1:9090', allowInsecure: true })))
    assert.doesNotThrow(() => core.resolveUpstream(up({ arcBaseUrl: 'https://arc.example.com' })))
    assert.doesNotThrow(() => core.resolveUpstream(up({ network: 'regtest', arcBaseUrl: 'http://127.0.0.1:9090' })))
  })
  it('logs the effective upstream at start and shows it on the authenticated /status only', async () => {
    const lines = []
    const r = await rig({ log: (...a) => lines.push(a.join(' ')), config: up({ network: 'regtest', arcBaseUrl: 'http://127.0.0.1:9090' }) })
    assert.ok(lines.some(l => /\[upstream\] network=regtest arc=http:\/\/127\.0\.0\.1:9090 woc=off/.test(l)), lines.join('|'))
    const op = await inproc(r.server, { url: '/status', headers: { Authorization: 'Bearer s3cret' } })
    assert.deepEqual(op.json().bridge.upstream, { network: 'regtest', arcBaseUrl: 'http://127.0.0.1:9090', wocBaseUrl: null, allowInsecure: false })
    const pub = await inproc(r.server, { url: '/status' })
    assert.equal(pub.json().bridge.upstream, undefined)
  })
  it('a bad mainnet upstream stops the bridge from starting', async () => {
    console.log = () => {}
    await assert.rejects(payRig({ config: up({ arcBaseUrl: 'http://127.0.0.1:9' }) }), /main/)
  })
})

describe('Q2: ARC 471, 472 and 473 are final refusals', () => {
  for (const code of [471, 472, 473]) {
    it(`HTTP ${code} with a WhatsOnChain 200 is not accepted, WoC not asked`, async () => {
      console.error = () => {}
      const log = []
      globalThis.fetch = async (u, i) => arcSays('STORED', log, 200, code)(String(u), i)
      const r = await core.strongBroadcast({ txRelay: null, bsvNodeClient: null }, job, fast)
      assert.equal(r.accepted, false)
      assert.equal(log.some(l => l.url.includes('whatsonchain')), false)
    })
  }
})

describe('Q3: a path is decoded once', () => {
  it('GET /token/100%25 reaches the store as "100%" and /token/a%2525b as "a%25b"', async () => {
    const r = await rig()
    const seen = []
    r.store.getToken = async (t) => { seen.push(t); return { tick: t } }
    const a = await inproc(r.server, { url: '/token/100%25' })
    assert.equal(a.status, 200, a.text)
    const b = await inproc(r.server, { url: '/token/a%2525b' })
    assert.equal(b.status, 200, b.text)
    assert.deepEqual(seen, ['100%', 'a%25b'])
  })
  it('GET /data/100%25 and /data/a%2525b reach the data relay as "100%" and "a%25b"', async () => {
    const r = await rig()
    const seen = []
    r.server._dataRelay = { queryEnvelopes: (t) => { seen.push(t); return { envelopes: [{ x: 1 }], hasMore: false } } }
    assert.equal((await inproc(r.server, { url: '/data/100%25' })).status, 200)
    assert.equal((await inproc(r.server, { url: '/data/a%2525b' })).status, 200)
    assert.deepEqual(seen, ['100%', 'a%25b'])
  })
})

describe('S5: a resubmission never overwrites a sweep', () => {
  const rec = (state, extra = {}) => ({ txid: '11'.repeat(32), vout: 0, state, satoshis: 1500, rawHex: 'aa', createdAt: 1, sweptTxid: null, ...extra })
  it('putReceiveRecord leaves a sweeping, swept or dead record untouched', async () => {
    const r = await rig()
    for (const st of ['sweeping', 'swept', 'dead']) {
      await r.store._paymentReceipts.put(`p!${'11'.repeat(32)}:0`, rec(st, { sweptTxid: 'ee'.repeat(32), sweepRawHex: 'bb' }))
      const out = await r.store.putReceiveRecord(rec('verified'))
      assert.equal(out.ok, false)
      const cur = await r.store.getReceiveRecord('11'.repeat(32), 0)
      assert.equal(cur.state, st)
      assert.equal(cur.sweepRawHex, 'bb')
    }
  })
  it('a sweep that marks the record while the resubmission waits for the lock wins', async () => {
    const r = await rig()
    const key = `p!${'11'.repeat(32)}:0`
    await r.store._paymentReceipts.put(key, rec('not-broadcast'))
    let pending
    await r.store._withLocks([key], async () => {
      pending = r.store.putReceiveRecord(rec('verified'))
      await new Promise(x => setTimeout(x, 20))
      await r.store._paymentReceipts.put(key, rec('sweeping', { sweptTxid: 'ee'.repeat(32), sweepRawHex: 'bb' }))
    })
    assert.equal((await pending).ok, false)
    assert.equal((await r.store.getReceiveRecord('11'.repeat(32), 0)).sweepRawHex, 'bb')
  })
  it('a not-broadcast record is merged, keeping its other fields', async () => {
    const r = await rig()
    await r.store._paymentReceipts.put(`p!${'11'.repeat(32)}:0`, rec('not-broadcast', { note: 'kept' }))
    assert.equal((await r.store.putReceiveRecord(rec('verified'))).ok, true)
    const cur = await r.store.getReceiveRecord('11'.repeat(32), 0)
    assert.deepEqual([cur.state, cur.note], ['verified', 'kept'])
  })
})

describe('nit: a replay is refused on the receipt before the full verification', () => {
  it('validate is not run for a transaction that already holds a receipt', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: makeTracker({ [p.height]: p.root }) })
    const post = (n) => inproc(r.server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json', ...p.headers }, body: JSON.stringify({ rawTx: userTx(n).toHex() }) })
    assert.equal((await post(1)).status, 200)
    const v = r.server._paymentVerifier
    let runs = 0
    const orig = v.validate.bind(v)
    v.validate = async (s) => { runs++; return orig(s) }
    const again = await post(2) // another user transaction: no grace, the gate asks the verifier
    assert.equal(again.status, 402)
    assert.equal(runs, 0)
  })
})
