import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { AuthFetch, PrivateKey, ProtoWallet, createNonce } from '@bsv/sdk'
import { inprocAs } from './helpers/inproc-id.js'
import { inproc } from './helpers/inproc.js'
import { buildPayment105 } from './helpers/pay105.js'
import { buildPayment, userTx, payerKey, payerPub, makeTracker, bridgePub } from './helpers/pay-fixtures.js'
import { payRig, sleep } from './helpers/pay-rig.js'
import { arcSays, arcAccepts, offline } from './helpers/net-mock.js'
import { authRig } from './helpers/auth-rig.js'
import { TestWallet, walletKey } from './helpers/pay-wallet.js'
import { PersistentStore } from '../lib/persistent-store.js'
import { SimulatedCrash } from '../lib/payments-brc.js'

const realFetch = globalThis.fetch
let net = arcAccepts
const origError = console.error
const origLog = console.log
let cleanups = []
afterEach(async () => {
  globalThis.fetch = realFetch
  net = arcAccepts
  console.error = origError
  console.log = origLog
  for (const f of cleanups) await f()
  cleanups = []
})

const utx = userTx(1)
const utxHex = utx.toHex()
async function rig (o = {}) {
  console.error = () => {}
  console.log = () => {}
  globalThis.fetch = async (u, init) => net(String(u), init)
  const r = await payRig(o)
  cleanups.push(() => r.close())
  return r
}
const ID = payerPub
const post = (r, headers = {}, { as = ID, tx = utxHex, path = '/v1/tx' } = {}) => inprocAs(r.server, as, {
  method: 'POST', url: path,
  headers: { 'Content-Type': 'application/json', ...headers },
  body: JSON.stringify(path === '/broadcast' ? { rawHex: tx } : { rawTx: tx })
})
const trackerFor = (p) => makeTracker({ [p.height]: p.root })
const prefixOf = async (r) => r.server._paymentVerifier.newPrefix()

describe('BRC-105 payments (on a BRC-104 verified request)', () => {
  it('the 402 offers the four BRC-105 headers, with a prefix the bridge can recognise; BRC-121 headers too', async () => {
    const r = await rig()
    const res = await post(r)
    assert.equal(res.status, 402)
    assert.equal(res.headers['x-bsv-payment-version'], '1.0')
    assert.equal(res.headers['x-bsv-payment-satoshis-required'], '1000')
    assert.equal(res.headers['x-bsv-auth-identity-key'], bridgePub)
    assert.ok(res.headers['x-bsv-payment-derivation-prefix'].length > 20)
    assert.equal(res.headers['x-bsv-sats'], '1000')
    // without a verified identity the BRC-105 headers are not offered
    const plain = await inproc(r.server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rawTx: utxHex }) })
    assert.equal(plain.headers['x-bsv-payment-version'], undefined)
    // two offers carry two different prefixes
    const again = await post(r)
    assert.notEqual(again.headers['x-bsv-payment-derivation-prefix'], res.headers['x-bsv-payment-derivation-prefix'])
  })

  it('a valid payment is taken, broadcast and served; the record says brc105', async () => {
    const r = await rig()
    const prefix = await prefixOf(r)
    const p = await buildPayment105({ prefix, sats: 1000 })
    r.tracker.roots[p.height] = p.root
    const res = await post(r, { 'x-bsv-payment': p.header })
    assert.equal(res.status, 200, res.text)
    assert.equal(res.headers['x-bsv-payment-satoshis-paid'], '1000')
    await sleep(20)
    const rec = await r.store.getReceiveRecord(p.txid, 0)
    assert.equal(rec.scheme, 'brc105')
    assert.equal(rec.state, 'accepted')
    assert.equal(rec.derivationPrefix, prefix)
    assert.equal(rec.derivationSuffix, p.suffix)
    assert.equal(rec.senderIdentityKey, ID)
    assert.equal(rec.outcome, 'served')
    assert.equal(r.t.p2p[0], p.tx.toHex())
    // and the grace window covers a retry of the same transaction
    assert.equal((await post(r)).status, 200)
  })

  it('malformed x-bsv-payment: 400', async () => {
    const r = await rig()
    const prefix = await prefixOf(r)
    const p = await buildPayment105({ prefix, sats: 1000 })
    const bad = [
      'not json', '[]', '"x"', 'null', '{}',
      JSON.stringify({ derivationPrefix: prefix, derivationSuffix: p.suffix }),
      JSON.stringify({ derivationPrefix: prefix, derivationSuffix: p.suffix, transaction: '***' }),
      JSON.stringify({ derivationPrefix: 'a'.repeat(129), derivationSuffix: p.suffix, transaction: p.transaction }),
      JSON.stringify({ derivationPrefix: prefix, derivationSuffix: '', transaction: p.transaction }),
      JSON.stringify({ derivationPrefix: 5, derivationSuffix: p.suffix, transaction: p.transaction })
    ]
    for (const b of bad) {
      const res = await post(r, { 'x-bsv-payment': b })
      assert.equal(res.status, 400, b.slice(0, 40))
    }
    assert.deepEqual(r.t.p2p, [])
  })

  it('a prefix this bridge did not issue is refused', async () => {
    const r = await rig()
    const foreign = await createNonce(new ProtoWallet(PrivateKey.fromString('77'.repeat(32))))
    const p = await buildPayment105({ prefix: foreign, sats: 1000 })
    r.tracker.roots[p.height] = p.root
    const res = await post(r, { 'x-bsv-payment': p.header })
    assert.equal(res.status, 402)
    assert.equal(res.json().error, 'prefix_not_issued')
    assert.deepEqual(r.t.p2p, [])
    assert.equal(await r.store.getReceiveRecord(p.txid, 0), null)
    const garbage = await buildPayment105({ prefix: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', sats: 1000 })
    assert.equal((await post(r, { 'x-bsv-payment': garbage.header })).json().error, 'prefix_not_issued')
  })

  it('a used prefix cannot be used again, even with another transaction', async () => {
    const r = await rig()
    const prefix = await prefixOf(r)
    const a = await buildPayment105({ prefix, sats: 1000 })
    const b = await buildPayment105({ prefix, sats: 1000, height: 900002 })
    r.tracker.roots[a.height] = a.root
    r.tracker.roots[b.height] = b.root
    assert.equal((await post(r, { 'x-bsv-payment': a.header })).status, 200)
    const res = await post(r, { 'x-bsv-payment': b.header }, { tx: userTx(5).toHex() })
    assert.equal(res.status, 402)
    assert.equal(res.json().error, 'prefix_used')
    assert.equal(await r.store.getReceiveRecord(b.txid, 0), null)
  })

  it('a prefix is burnt as soon as a payment that fits it is presented, even if that payment then fails', async () => {
    const r = await rig()
    net = offline // P2P would take it; only ARC or WoC may count
    const prefix = await prefixOf(r)
    const p = await buildPayment105({ prefix, sats: 1000 })
    r.tracker.roots[p.height] = p.root
    const first = await post(r, { 'x-bsv-payment': p.header })
    assert.equal(first.json().error, 'payment_not_accepted')
    // a DIFFERENT payment on the burnt prefix is refused
    const q = await buildPayment105({ prefix, sats: 1000, height: 900002 })
    r.tracker.roots[q.height] = q.root
    const second = await post(r, { 'x-bsv-payment': q.header })
    assert.equal(second.json().error, 'prefix_used')
  })

  it('the payment output must be at index 0; a short payment is refused; overpayment kept', async () => {
    const r = await rig()
    const mk = async (o) => { const p = await buildPayment105({ prefix: await prefixOf(r), ...o }); r.tracker.roots[p.height] = p.root; return p }
    const decoy = await mk({ sats: 1000, decoy: true })
    assert.equal((await post(r, { 'x-bsv-payment': decoy.header })).json().error, 'wrong_script')
    const short = await mk({ sats: 999 })
    assert.equal((await post(r, { 'x-bsv-payment': short.header })).json().error, 'insufficient_payment')
    const over = await mk({ sats: 4000 })
    const res = await post(r, { 'x-bsv-payment': over.header }, { tx: userTx(7).toHex() })
    assert.equal(res.status, 200)
    assert.equal(res.headers['x-bsv-payment-satoshis-paid'], '4000')
  })

  it('the payer is the session identity: a payment derived for another identity does not match', async () => {
    const r = await rig()
    const p = await buildPayment105({ prefix: await prefixOf(r), sats: 1000 })
    r.tracker.roots[p.height] = p.root
    const other = PrivateKey.fromString('88'.repeat(32)).toPublicKey().toString()
    const res = await post(r, { 'x-bsv-payment': p.header }, { as: other })
    assert.equal(res.status, 402)
    assert.equal(res.json().error, 'wrong_script')
  })

  it('without BRC-104 there is no BRC-105: 402 brc104_required', async () => {
    const r = await rig()
    const p = await buildPayment105({ prefix: await prefixOf(r), sats: 1000 })
    const res = await inproc(r.server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json', 'x-bsv-payment': p.header }, body: JSON.stringify({ rawTx: utxHex }) })
    assert.equal(res.status, 402)
    assert.equal(res.json().error, 'brc104_required')
  })

  it('brc105 off: not offered and not taken', async () => {
    const r = await rig({ config: { payments: { brc105: false } } })
    const offer = await post(r)
    assert.equal(offer.headers['x-bsv-payment-version'], undefined)
    assert.equal(offer.headers['x-bsv-sats'], '1000')
    const p = await buildPayment105({ prefix: 'x'.repeat(30), sats: 1000 })
    assert.equal((await post(r, { 'x-bsv-payment': p.header })).json().error, 'brc105_not_offered')
  })

  it('one txid, one purchase across schemes: BRC-105 payment txid reused as BRC-121 or x402 is refused', async () => {
    const r = await rig()
    const p = await buildPayment105({ prefix: await prefixOf(r), sats: 1000 })
    r.tracker.roots[p.height] = p.root
    assert.equal((await post(r, { 'x-bsv-payment': p.header })).status, 200)
    const res = await post(r, { 'x-402-proof': p.txid }, { tx: userTx(8).toHex(), path: '/broadcast' })
    assert.equal(res.json().error, 'already_used')
    // the other way: a BRC-121 payment txid cannot be presented under BRC-105 (it would fail the prefix first)
    const q = await buildPayment({ sats: 1000 })
    r.tracker.roots[q.height] = q.root
    assert.equal((await inproc(r.server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json', ...q.headers }, body: JSON.stringify({ rawTx: userTx(9).toHex() }) })).status, 200)
    const t = Buffer.from(q.tx.toAtomicBEEF()).toString('base64')
    const forged = JSON.stringify({ derivationPrefix: await prefixOf(r), derivationSuffix: 'c3VmZg==', transaction: t })
    assert.equal((await post(r, { 'x-bsv-payment': forged }, { tx: userTx(10).toHex() })).status, 402)
  })

  it('more than one scheme at once: 400', async () => {
    const r = await rig()
    const p = await buildPayment105({ prefix: await prefixOf(r), sats: 1000 })
    const q = await buildPayment({ sats: 1000 })
    const res = await post(r, { 'x-bsv-payment': p.header, ...q.headers })
    assert.equal(res.status, 400)
    assert.equal(res.json().error, 'ambiguous_payment')
  })

  it('crash after the claim: the prefix stays burnt, the record is absent; crash after the record: the record survives', async () => {
    const r1 = await rig()
    const prefix = await prefixOf(r1)
    const p = await buildPayment105({ prefix, sats: 1000 })
    r1.tracker.roots[p.height] = p.root
    r1.server._paymentVerifier.crashPoint = (pt) => { if (pt === 'record') throw new SimulatedCrash(pt) }
    assert.equal((await post(r1, { 'x-bsv-payment': p.header })).status, 500)
    await r1.store.close()
    await sleep(5)
    const store2 = new PersistentStore(r1.dir)
    await store2.open()
    await store2.cleanupStaleClaims(1)
    assert.equal((await store2.getReceiveRecord(p.txid, 0)).state, 'verified') // enough to recover the coins
    assert.equal((await store2.claimPrefix(prefix)).ok, false) // and the prefix is burnt: no replay
    await store2.close()
  })
})

describe('BRC-105 conformance: the SDK AuthFetch pays a real bridge on a loopback port', () => {
  it('402, pay, 200 with no test code touching the headers; the second request is free (grace)', async () => {
    console.error = () => {}
    console.log = () => {}
    // loopback goes to the real fetch; everything else is the mocked upstream (never the real network)
    globalThis.fetch = async (u, init) => String(u).startsWith('http://127.0.0.1') ? realFetch(u, init) : net(String(u), init)
    const dir = await mkdtemp(join(tmpdir(), 'bridge-105-'))
    const store = new PersistentStore(dir)
    await store.open()
    const tracker = makeTracker({})
    const r = await authRig({
      store,
      tracker,
      config: { x402: { enabled: true, payTo: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', endpoints: { 'POST:/v1/tx': 1000 } } }
    })
    cleanups.push(async () => { await r.stop(); await store.close(); await rm(dir, { recursive: true, force: true }) })
    const wallet = new TestWallet(walletKey(0x52), { onFunding: (h, root) => { tracker.roots[h] = root } })
    const c = new AuthFetch(wallet)
    const tx = userTx(3)
    const res = await c.fetch(`${r.base}/v1/tx`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rawTx: tx.toHex() }) })
    assert.equal(res.status, 200, await res.text())
    assert.equal(res.headers.get('x-bsv-payment-satoshis-paid'), '1000')
    assert.equal(wallet.actions.length, 1)
    assert.equal(wallet.actions[0].options.randomizeOutputs, false)
    const recs = await store.getReceiveRecords()
    assert.equal(recs.length, 1)
    assert.equal(recs[0].scheme, 'brc105')
    assert.equal(recs[0].state, 'accepted')
    assert.equal(recs[0].senderIdentityKey, (await wallet.getPublicKey({ identityKey: true })).publicKey)
    assert.equal(r.t.p2p.length, 2) // the payment, then the transaction
    // same transaction again: covered by the payment already taken
    const again = await c.fetch(`${r.base}/v1/tx`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rawTx: tx.toHex() }) })
    assert.equal(again.status, 200)
    assert.equal(wallet.actions.length, 1)
    // a different transaction pays again
    const other = await c.fetch(`${r.base}/v1/tx`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rawTx: userTx(4).toHex() }) })
    assert.equal(other.status, 200)
    assert.equal(wallet.actions.length, 2)
    assert.equal((await store.getReceiveRecords()).length, 2)
    // two different prefixes were used
    const rs = await store.getReceiveRecords()
    assert.notEqual(rs[0].derivationPrefix, rs[1].derivationPrefix)
  })

  it('the swept coins are spendable with the derived key (sweep of a BRC-105 payment, transactions only)', async () => {
    console.error = () => {}
    console.log = () => {}
    const { buildSweep } = await import('../lib/payment-sweep.js')
    const { bridgeWif, bridgeKey } = await import('./helpers/pay-fixtures.js')
    const { MerklePath } = await import('@bsv/sdk')
    const r = await rig()
    const p = await buildPayment105({ prefix: await prefixOf(r), sats: 1500 })
    r.tracker.roots[p.height] = p.root
    assert.equal((await post(r, { 'x-bsv-payment': p.header })).status, 200)
    await sleep(20)
    const rec = await r.store.getReceiveRecord(p.txid, 0)
    const built = await buildSweep({ config: { wif: bridgeWif, pubkeyHex: bridgeKey.toPublicKey().toString() }, records: [rec] })
    built.tx.inputs[0].sourceTransaction.merklePath = MerklePath.fromCoinbaseTxidAndHeight(p.txid, 1)
    assert.equal(await built.tx.verify('scripts only'), true)
  })
})
