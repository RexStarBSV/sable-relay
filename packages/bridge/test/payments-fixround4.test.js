import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { Transaction } from '@bsv/sdk'
import { inproc } from './helpers/inproc.js'
import { inprocAs } from './helpers/inproc-id.js'
import { buildPayment105 } from './helpers/pay105.js'
import { buildPayment, userTx, makeTracker, payerPub } from './helpers/pay-fixtures.js'
import { payRig } from './helpers/pay-rig.js'
import { arcAccepts } from './helpers/net-mock.js'
import * as core from '../lib/broadcast-core.js'
import { parseSubmission } from '../lib/tx-formats.js'
import * as formats from '../lib/tx-formats.js'

/** Fix round 4 (step 18 findings): the x402 gate's upstream, Atomic BEEF toward ARC. */
const realFetch = globalThis.fetch
const origError = console.error
const origLog = console.log
let cleanups = []
afterEach(async () => {
  globalThis.fetch = realFetch
  console.error = origError
  console.log = origLog
  core.configureUpstream({})
  for (const f of cleanups) await f()
  cleanups = []
})
async function rig (o = {}, fetchImpl = (u, i) => arcAccepts(u, i)) {
  console.error = () => {}
  console.log = () => {}
  globalThis.fetch = async (u, init) => fetchImpl(String(u), init)
  const r = await payRig({ ...o, config: { payments: { arcPollAttempts: 1, arcPollIntervalMs: 0 }, ...(o.config || {}) } })
  cleanups.push(() => r.close())
  return r
}
const isAtomic = (b) => Buffer.from(b).subarray(0, 4).toString('hex') === '01010101'

describe('1. the x402 gate looks transactions up through config.upstream', () => {
  const proofPost = (r, txid) => inproc(r.server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json', 'x-402-proof': txid }, body: JSON.stringify({ rawTx: userTx(3).toHex() }) })
  it('an unknown proof goes to the configured WhatsOnChain base, never the mainnet one', async () => {
    const urls = []
    const r = await rig({ config: { upstream: { network: 'regtest', arcBaseUrl: 'http://127.0.0.1:9090', wocBaseUrl: 'http://127.0.0.1:2/v1/bsv/regtest' } } },
      (u) => { urls.push(u); return { ok: false, status: 404, json: async () => ({}), text: async () => '' } })
    await proofPost(r, 'ab'.repeat(32))
    assert.ok(urls.some(u => u.startsWith('http://127.0.0.1:2/v1/bsv/regtest/tx/')), urls.join(' '))
    assert.equal(urls.some(u => u.includes('api.whatsonchain.com')), false)
  })
  it('regtest with no WhatsOnChain configured: nothing is contacted, the gate answers 503 upstream_unavailable', async () => {
    const urls = []
    const r = await rig({ config: { upstream: { network: 'regtest', arcBaseUrl: 'http://127.0.0.1:9090' } } }, (u) => { urls.push(u); throw new Error('no network') })
    const res = await proofPost(r, 'cd'.repeat(32))
    assert.equal(urls.length, 0)
    assert.equal(res.status, 503)
    assert.equal(res.json().error, 'upstream_unavailable')
  })
})

describe('2. Atomic BEEF is never forwarded to ARC as it came', () => {
  it('upstreamBodyFor: Atomic BEEF becomes EF (parents were sent first); BEEF, EF and raw are kept', async () => {
    const p = await buildPayment({ sats: 1000, atomic: true })
    const sub = parseSubmission(Buffer.from(p.tx.toAtomicBEEF()))
    assert.equal(sub.format, 'atomic-beef')
    assert.equal(typeof formats.upstreamBodyFor, 'function')
    const body = formats.upstreamBodyFor(sub)
    assert.equal(isAtomic(body), false)
    assert.equal(Transaction.fromEF(Array.from(body)).id('hex'), p.txid)
    const plain = parseSubmission(Buffer.from(p.tx.toBEEF()))
    assert.equal(formats.upstreamBodyFor(plain), plain.originalBytes)
  })
  it('a BRC-121 payment sent as Atomic BEEF reaches ARC as EF', async () => {
    const p = await buildPayment({ sats: 1000, atomic: true })
    const bodies = []
    const r = await rig({ tracker: makeTracker({ [p.height]: p.root }) }, (u, init = {}) => { if ((init.method || 'GET') === 'POST') bodies.push(init.body); return arcAccepts(u, init) })
    const res = await inproc(r.server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json', ...p.headers }, body: JSON.stringify({ rawTx: userTx(1).toHex() }) })
    assert.equal(res.status, 200, res.text)
    assert.ok(bodies.length >= 1)
    assert.equal(bodies.some(b => isAtomic(b)), false)
  })
  it('a BRC-105 payment (Atomic BEEF) reaches ARC as EF', async () => {
    const bodies = []
    const r = await rig({}, (u, init = {}) => { if ((init.method || 'GET') === 'POST') bodies.push(init.body); return arcAccepts(u, init) })
    const prefix = await r.server._paymentVerifier.newPrefix()
    const p = await buildPayment105({ prefix, sats: 1000 })
    r.tracker.roots[p.height] = p.root
    const res = await inprocAs(r.server, payerPub, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json', 'x-bsv-payment': p.header }, body: JSON.stringify({ rawTx: userTx(1).toHex() }) })
    assert.equal(res.status, 200, res.text)
    assert.equal(bodies.some(b => isAtomic(b)), false)
  })
})
