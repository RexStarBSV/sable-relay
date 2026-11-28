import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { Transaction, P2PKH, UnlockingScript, MerklePath, Beef, AuthFetch, CompletedProtoWallet, PrivateKey } from '@bsv/sdk'
import { inproc } from './helpers/inproc.js'
import { inprocAs } from './helpers/inproc-id.js'
import { buildPayment, userTx, makeTracker, payerKey, payerPub, bridgeWif } from './helpers/pay-fixtures.js'
import { buildPayment105 } from './helpers/pay105.js'
import { payRig, sleep } from './helpers/pay-rig.js'
import { authRig } from './helpers/auth-rig.js'
import { TestWallet, walletKey } from './helpers/pay-wallet.js'
import { arcSays, arcAccepts, offline } from './helpers/net-mock.js'
import { PaymentVerifier } from '../lib/payments-brc.js'
import { createCombinedGate } from '../lib/payment-gate.js'
import { PersistentStore } from '../lib/persistent-store.js'
import { Brc104Server, AuthError } from '../lib/brc104-server.js'
import { getIdentity } from '../lib/bridge-identity.js'
import { parseSubmission } from '../lib/tx-formats.js'
import { runSweep } from '../lib/payment-sweep.js'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

/**
 * Fix round 1 (review of Group B, 2026-11-24): every item has a test that fails on the old code.
 */
const realFetch = globalThis.fetch
const origError = console.error
const origLog = console.log
let net = arcAccepts
let cleanups = []
let errors = []
afterEach(async () => {
  globalThis.fetch = realFetch
  console.error = origError
  console.log = origLog
  net = arcAccepts
  errors = []
  for (const f of cleanups) await f()
  cleanups = []
})

async function rig (o = {}) {
  console.error = (...a) => { errors.push(a.map(String).join(' ')) }
  console.log = () => {}
  globalThis.fetch = async (u, init) => net(String(u), init)
  const r = await payRig({ ...o, config: { payments: { arcPollAttempts: 1, arcPollIntervalMs: 0 }, ...(o.config || {}) } })
  cleanups.push(() => r.close())
  return r
}
const utx = userTx(1)
const postTx = (server, headers = {}, tx = utx.toHex(), path = '/v1/tx') => inproc(server, {
  method: 'POST', url: path, headers: { 'Content-Type': 'application/json', ...headers },
  body: JSON.stringify(path === '/v1/tx' || path === '/api/broadcast' || path === '/v1/tx/' ? { rawTx: tx } : { rawHex: tx })
})
const trackerFor = (p) => makeTracker({ [p.height]: p.root })
const accepted = async (r) => (await r.store.getReceiveRecords({ states: ['accepted'] })).length

describe('M1: acceptance is the strong rule every time', () => {
  for (const st of ['DOUBLE_SPEND_ATTEMPTED', 'REJECTED']) {
    it(`a payment spending an already-spent coin (ARC says ${st}) is refused, even though a P2P node asked for it; no accepted record, no receipt, nothing served`, async () => {
      const p = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: trackerFor(p) }) // covered path: the old code took a P2P getdata as acceptance
      net = arcSays(st)
      const res = await postTx(r.server, p.headers)
      assert.equal(res.status, 402, res.text)
      assert.equal(res.json().error, 'payment_not_accepted')
      assert.ok(r.t.p2p.includes(p.tx.toHex()), 'P2P ran (propagation) and its getdata did not count')
      assert.equal(await accepted(r), 0)
      assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'not-broadcast')
      assert.equal(await r.store._paymentReceipts.get(`u!${p.txid}`), undefined)
      assert.equal(r.t.p2p.includes(utx.toHex()), false) // the user's transaction was never served
    })
  }

  it('a P2P getdata alone never counts: with ARC and WoC both down the payment is refused', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p) })
    net = offline
    assert.equal((await postTx(r.server, p.headers)).status, 402)
    assert.equal(await accepted(r), 0)
  })

  it('a WhatsOnChain 200 counts', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p) })
    net = (u) => u.includes('whatsonchain') ? { ok: true, status: 200, json: async () => ({}), text: async () => 'x' } : { ok: false, status: 500, json: async () => ({}), text: async () => '' }
    assert.equal((await postTx(r.server, p.headers)).status, 200)
  })

  it('a malleated twin spending the same outpoint is refused by the outpoint claim, before any network call', async () => {
    const a = await buildPayment({ sats: 1000 })
    const b = await buildPayment({ sats: 1000, funding: a.gp }) // same coin, another txid
    assert.notEqual(a.txid, b.txid)
    const r = await rig({ tracker: trackerFor(a) })
    assert.equal((await postTx(r.server, a.headers)).status, 200)
    const calls = []
    net = (u, init) => { calls.push(u); return arcAccepts(u, init) }
    const twin = await postTx(r.server, b.headers, userTx(2).toHex())
    assert.equal(twin.status, 402)
    assert.equal(twin.json().error, 'input_already_claimed')
    assert.equal(calls.length, 0)
    assert.equal(await r.store.getReceiveRecord(b.txid, 0), null)
    assert.equal(await accepted(r), 1)
  })

  it('the outpoint claim is released when the first payment is refused: the coin can pay again', async () => {
    const a = await buildPayment({ sats: 1000 })
    const b = await buildPayment({ sats: 1000, funding: a.gp })
    const r = await rig({ tracker: trackerFor(a) })
    net = arcSays('REJECTED')
    assert.equal((await postTx(r.server, a.headers)).status, 402)
    assert.equal(await r.store._paymentReceipts.get(`i!${a.gp.id('hex')}:0`), undefined)
    net = arcAccepts
    assert.equal((await postTx(r.server, b.headers)).status, 200)
  })

  it('concurrent twins on one coin: exactly one is taken', async () => {
    const a = await buildPayment({ sats: 1000 })
    const b = await buildPayment({ sats: 1000, funding: a.gp })
    const r = await rig({ tracker: trackerFor(a) })
    const res = await Promise.all([postTx(r.server, a.headers, userTx(3).toHex()), postTx(r.server, b.headers, userTx(4).toHex())])
    assert.deepEqual(res.map(x => x.status).sort(), [200, 402])
    assert.equal(await accepted(r), 1)
  })
})

describe('S1: grace only for a subset of the paid submission', () => {
  // C spends P (unmined); a BEEF of C carries P. X is an unrelated unmined transaction.
  const chain = () => {
    const gp = new Transaction()
    gp.addInput({ sourceTXID: '07'.repeat(32), sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
    gp.addOutput({ lockingScript: new P2PKH().lock(payerKey.toPublicKey().toAddress()), satoshis: 50000 })
    gp.merklePath = MerklePath.fromCoinbaseTxidAndHeight(gp.id('hex'), 800000)
    const mk = (src, sats) => {
      const t = new Transaction()
      t.addInput({ sourceTransaction: src, sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
      t.addOutput({ lockingScript: new P2PKH().lock(payerKey.toPublicKey().toAddress()), satoshis: sats })
      return t
    }
    const P = mk(gp, 40000)
    const C = mk(P, 30000)
    const gp2 = new Transaction()
    gp2.addInput({ sourceTXID: '08'.repeat(32), sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
    gp2.addOutput({ lockingScript: new P2PKH().lock(payerKey.toPublicKey().toAddress()), satoshis: 50000 })
    gp2.merklePath = MerklePath.fromCoinbaseTxidAndHeight(gp2.id('hex'), 800001)
    const X = mk(gp2, 45000)
    return { C, P, X }
  }
  const postBeef = (server, bytes, headers = {}) => inproc(server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/octet-stream', ...headers }, body: Buffer.from(bytes) })

  it('a paid txid cannot carry other transactions in for free', async () => {
    const { C, X } = chain()
    const pay = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(pay) })
    const paid = await postBeef(r.server, C.toBEEF(), pay.headers)
    assert.equal(paid.status, 200, paid.text)
    // the same transaction again, same submission: free
    assert.equal((await postBeef(r.server, C.toBEEF())).status, 200)
    // the raw transaction alone (a subset of what was paid for): free
    assert.equal((await inproc(r.server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rawTx: C.toHex() }) })).status, 200)
    // the same subject txid but a BEEF that also carries an unrelated unmined transaction: not covered
    const beef = new Beef()
    beef.mergeTransaction(C)
    beef.mergeTransaction(X)
    const sub = parseSubmission(Buffer.from(beef.toBinary()), { structure: false })
    assert.equal(sub.txid, C.id('hex'))
    const bigger = await postBeef(r.server, beef.toBinary())
    assert.equal(bigger.status, 402)
    assert.equal(sub.ancestors.length, 2)
  })
})

describe('S2: a not-broadcast payment can be presented again without paying again', () => {
  it('BRC-121: the same transaction, outside the 30 s window, after it came back not-broadcast', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p) })
    net = arcSays(null)
    assert.equal((await postTx(r.server, p.headers)).json().error, 'payment_not_accepted')
    assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'not-broadcast')
    r.server._paymentVerifier.now = () => Date.now() + 10 * 60000 // far outside the window
    net = arcAccepts
    const again = await postTx(r.server, p.headers)
    assert.equal(again.status, 200, again.text)
    assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'accepted')
    // a different transaction outside the window is still refused
    const other = await buildPayment({ sats: 1000 })
    r.tracker.roots[other.height] = other.root
    assert.equal((await postTx(r.server, other.headers, userTx(5).toHex())).json().error, 'time_out_of_window')
  })

  it('BRC-105: the burnt prefix names the transaction, which may be presented again', async () => {
    const r = await rig()
    const prefix = await r.server._paymentVerifier.newPrefix()
    const p = await buildPayment105({ prefix, sats: 1000 })
    r.tracker.roots[p.height] = p.root
    const post = (hdr, tx = utx.toHex()) => inprocAs(r.server, payerPub, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json', ...hdr }, body: JSON.stringify({ rawTx: tx }) })
    net = arcSays(null)
    assert.equal((await post({ 'x-bsv-payment': p.header })).json().error, 'payment_not_accepted')
    net = arcAccepts
    const again = await post({ 'x-bsv-payment': p.header })
    assert.equal(again.status, 200, again.text)
    // and once accepted, the prefix is spent for good
    const third = await post({ 'x-bsv-payment': p.header }, userTx(6).toHex())
    assert.equal(third.status, 402)
  })

  it('a weak answer (SENT_TO_NETWORK) is followed by a status poll before the payment is refused', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: makeTracker({}) }) // uncovered
    net = arcSays((txid, kind) => kind === 'post' ? 'SENT_TO_NETWORK' : 'SEEN_ON_NETWORK')
    const res = await postTx(r.server, p.headers)
    assert.equal(res.status, 200, res.text)
  })
})

describe('S3: the sweep uses the strong rule through the operator route', () => {
  const poll = async (r, jobId) => {
    for (let i = 0; i < 200; i++) { const j = r.server._jobs.get(jobId); if (j && j.done) return j; await sleep(25) }
    throw new Error('job did not finish')
  }
  it('a sweep a P2P node asked for but no ARC or WoC accepted is not swept and writes no utxos entry', async () => {
    const p = await buildPayment({ sats: 5000 })
    const r = await rig({ tracker: trackerFor(p) })
    assert.equal((await postTx(r.server, p.headers)).status, 200)
    await sleep(30)
    net = (u, init) => (init && init.method === 'POST') ? offline(u) : arcAccepts(u, init) // alive per GET status, but nothing accepts a POST
    const sw = await inproc(r.server, { method: 'POST', url: '/payments/sweep', headers: { Authorization: 'Bearer s3cret' }, body: '{}' })
    await poll(r, sw.json().jobId)
    assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'sweeping') // kept, bytes stored
    assert.equal((await r.store.getUnspentUtxos()).length, 0)
    assert.ok(r.t.p2p.length >= 2) // P2P was offered the sweep and its getdata did not count
  })
})

describe('S5: an outcome update never undoes a newer state', () => {
  it('a slow outcome patch and a sweep marking race: sweeping and the sweep bytes survive', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bridge-s5-'))
    const store = new PersistentStore(dir)
    await store.open()
    cleanups.push(async () => { await store.close(); await rm(dir, { recursive: true, force: true }) })
    const txid = 'c'.repeat(64)
    await store.putReceiveRecord({ txid, vout: 0, state: 'accepted', outcome: 'paid', satoshis: 1000, createdAt: 1 })
    const realGet = store.getReceiveRecord.bind(store)
    let first = true
    store.getReceiveRecord = async (...a) => { const v = await realGet(...a); if (first) { first = false; await sleep(40) } return v }
    const outcome = store.updateReceiveRecord(txid, 0, { outcome: 'served', httpStatus: 200 })
    await sleep(5)
    const mark = store.markReceiveState([{ txid, vout: 0 }], { state: 'sweeping', sweptTxid: 'd'.repeat(64), sweepRawHex: 'aa' })
    await Promise.all([outcome, mark])
    const rec = await realGet(txid, 0)
    assert.equal(rec.state, 'sweeping')
    assert.equal(rec.sweptTxid, 'd'.repeat(64))
    assert.equal(rec.sweepRawHex, 'aa')
    assert.equal(rec.outcome, 'served')
  })
})

describe('S6: rate limits behind Tor', () => {
  it('an empty peek bucket answers 429 instead of skipping the peek (and charging an honest payer again)', async () => {
    const r = await rig()
    const codes = []
    for (let i = 0; i < 12; i++) codes.push((await postTx(r.server, {}, userTx(10 + i).toHex(), '/broadcast')).status)
    assert.equal(codes[0], 402)
    assert.ok(codes.includes(429), codes.join(','))
  })

  it('an allowlisted claimed key has its own handshake bucket: a flood from one source cannot lock it out', async () => {
    const id = getIdentity({ wif: bridgeWif })
    const op = PrivateKey.fromString('71'.repeat(32))
    const opPub = op.toPublicKey().toString()
    const s = new Brc104Server({ wallet: id.wallet, identityKey: id.publicKeyHex, limits: { handshakesPerMinute: 3 }, isAllowlisted: (k) => k === opPub })
    const init = (k, n) => ({ version: '0.1', messageType: 'initialRequest', identityKey: k, initialNonce: Buffer.from(n.padEnd(12, 'x')).toString('base64') })
    let n = 0
    for (let i = 0; i < 40; i++) { try { await s.handshake(init(PrivateKey.fromString('72'.repeat(32)).toPublicKey().toString(), 'f' + (n++)), '127.0.0.1') } catch (e) { assert.equal(e.status, 429) } }
    await assert.rejects(s.handshake(init(PrivateKey.fromString('72'.repeat(32)).toPublicKey().toString(), 'f' + (n++)), '127.0.0.1'), (e) => e.status === 429) // the flood is shut out
    const ok = await s.handshake(init(opPub, 'operator1'), '127.0.0.1') // same source, allowlisted key: served
    assert.equal(ok.messageType, 'initialResponse')
  })
})

describe('S7: replay memory is bounded', () => {
  it('the default request budget per session is about 500', () => {
    const id = getIdentity({ wif: bridgeWif })
    assert.equal(new Brc104Server({ wallet: id.wallet, identityKey: id.publicKeyHex }).maxRequestsPerSession, 500)
  })

  it('a global cap on stored ids drops the oldest sessions first', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'bridge-s7-'))
    const r = await authRig({ config: { auth: { maxReplayIds: 6 } } })
    cleanups.push(async () => { await r.stop(); await rm(dir, { recursive: true, force: true }) })
    console.log = () => {}
    const clients = [1, 2, 3, 4].map(i => new AuthFetch(new CompletedProtoWallet(PrivateKey.fromString(String(i).repeat(64).slice(0, 64).replace(/^(.)/, '8')))))
    for (const c of clients) assert.equal((await c.fetch(`${r.base}/health`)).status, 200)
    const st = r.server._brc104.stats()
    assert.ok(st.replayIds <= 6, JSON.stringify(st))
    assert.equal(st.sessions, 3) // the oldest session went
  })
})

describe('S8: only the subject input chain is broadcast, under one deadline', () => {
  it('an unrelated unmined transaction in the BEEF is not broadcast; the real parent is', async () => {
    const gp = new Transaction()
    gp.addInput({ sourceTXID: '09'.repeat(32), sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
    gp.addOutput({ lockingScript: new P2PKH().lock(payerKey.toPublicKey().toAddress()), satoshis: 50000 })
    gp.merklePath = MerklePath.fromCoinbaseTxidAndHeight(gp.id('hex'), 800000)
    const spend = (src) => { const t = new Transaction(); t.addInput({ sourceTransaction: src, sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff }); t.addOutput({ lockingScript: new P2PKH().lock(payerKey.toPublicKey().toAddress()), satoshis: 40000 }); return t }
    const parent = spend(gp)
    const child = spend(parent)
    const gp2 = new Transaction()
    gp2.addInput({ sourceTXID: '0a'.repeat(32), sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
    gp2.addOutput({ lockingScript: new P2PKH().lock(payerKey.toPublicKey().toAddress()), satoshis: 50000 })
    gp2.merklePath = MerklePath.fromCoinbaseTxidAndHeight(gp2.id('hex'), 800001)
    const stranger = spend(gp2)
    const beef = Beef.fromBinary(child.toBEEF())
    beef.mergeTransaction(stranger)
    const sub0 = parseSubmission(Buffer.from(beef.toBinary()), { structure: false })
    const sub = { ...sub0, txid: child.id('hex'), rawHex: child.toHex() } // the subject is the child (BEEF order is not ours to choose here)
    const posted = []
    globalThis.fetch = async (u, init) => { if ((init?.method || 'GET') === 'POST' && String(u).includes('/v1/tx')) posted.push(Buffer.from(init.body).toString('hex')); return arcAccepts(String(u), init) }
    console.error = () => {}
    const v = new PaymentVerifier({
      config: { payments: {} }, store: {}, identity: getIdentity({ wif: bridgeWif }),
      getBroadcastCtx: () => ({ txRelay: null, bsvNodeClient: null })
    })
    assert.deepEqual(v.inputChain(sub).map(a => a.txid), [parent.id('hex')])
    assert.equal(await v.broadcast(sub), true)
    assert.equal(posted.length, 2) // the parent, then the subject (with the BEEF)
    assert.ok(posted[0] === parent.toHex())
    assert.ok(!posted.some(h => h === stranger.toHex()))
  })

  it('one overall deadline: a settle that cannot finish in time answers not accepted', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p), config: { payments: { settleDeadlineMs: 80, arcPollAttempts: 0 } } })
    net = () => new Promise(() => {}) // never answers
    const t0 = Date.now()
    const res = await postTx(r.server, p.headers)
    assert.equal(res.status, 402)
    assert.ok(Date.now() - t0 < 3000)
  })
})

describe('nits', () => {
  it('N1: a failed paid-attempt write for an x402 payment is logged, not swallowed', async () => {
    const lines = []
    console.error = (...a) => lines.push(a.join(' '))
    const gate = createCombinedGate({
      config: { x402: { endpoints: { 'POST:/broadcast': 1000 } } },
      store: { hasPaidAttempt: async () => false, putPaidAttempt: async () => { throw new Error('disk full') } },
      legacyGate: async () => ({ ok: true, receipt: { txid: 'x' } }),
      verifier: {}, identityKey: payerPub, brc121: true, brc105: true
    })
    const out = await gate('POST', '/broadcast', { headers: { 'x-402-proof': 'ab' }, _userTxid: 'f'.repeat(64) })
    assert.equal(out.ok, true)
    assert.ok(lines.some(l => l.includes('paid-attempt') && l.includes('disk full')), lines.join('|'))
  })

  it('N2: a failed outcome update and a failed claim release are logged', async () => {
    const r = await rig()
    r.store.updateReceiveRecord = async () => { throw new Error('write failed') }
    const res = { statusCode: 200, end () { return true } }
    r.server._trackPaidOutcome(res, { txid: 'e'.repeat(64), vout: 0 })
    res.end()
    await sleep(10)
    assert.ok(errors.some(l => l.includes('outcome') && l.includes('write failed')), errors.join('|'))
    errors.length = 0
    r.store._paymentReceipts.get = async () => { throw new Error('read failed') }
    await r.store.releaseClaim('e'.repeat(64))
    assert.ok(errors.some(l => l.includes('release') && l.includes('read failed')), errors.join('|'))
  })

  it('N3: a tracker failure other than UNKNOWN_HEIGHT is a 503, not "invalid_payment"; nothing is charged', async () => {
    const p = await buildPayment({ sats: 1000 })
    const tracker = { async isValidRootForHeight () { throw new Error('store error') }, async currentHeight () { return 900100 } }
    const r = await rig({ tracker })
    const res = await postTx(r.server, p.headers)
    assert.equal(res.status, 503)
    assert.equal(res.json().error, 'tracker_unavailable')
    assert.equal(await r.store._paymentReceipts.get(`u!${p.txid}`), undefined)
    assert.equal(r.t.p2p.length, 0)
  })

  it('N6: POST /v1/tx/ (trailing slash) is served and charged as /v1/tx, never charged then 404', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p) })
    const res = await postTx(r.server, p.headers, utx.toHex(), '/v1/tx/')
    assert.equal(res.status, 200, res.text)
    assert.equal(res.json().txid, utx.id('hex'))
    assert.equal((await postTx(r.server, {}, utx.toHex(), '/v1/tx/')).status, 200) // grace through the same route
  })

  it('N7: payer keys and the export are for the admin role only', async () => {
    const admin = PrivateKey.fromString('a1'.repeat(32)).toPublicKey().toString()
    const reader = PrivateKey.fromString('a2'.repeat(32)).toPublicKey().toString()
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p), config: { auth: { allowlist: [{ identityKey: admin, roles: ['admin'] }, { identityKey: reader, roles: ['read'] }] } } })
    assert.equal((await postTx(r.server, p.headers)).status, 200)
    const get = (who, url) => inprocAs(r.server, who, { url })
    const readList = await get(reader, '/payments')
    assert.equal(readList.status, 200)
    assert.equal(readList.json().records[0].senderIdentityKey, undefined)
    assert.equal((await get(reader, '/payments?export=1')).status, 403)
    const adminExport = await get(admin, '/payments?export=1')
    assert.equal(adminExport.status, 200)
    assert.equal(adminExport.json().records[0].senderIdentityKey, payerPub)
    const secret = await inproc(r.server, { url: '/payments?export=1', headers: { Authorization: 'Bearer s3cret' } })
    assert.equal(secret.status, 200)
  })

  it('N5: a paid BRC-104 request whose answer cannot be signed is recorded failed-after-payment, not served', async () => {
    console.error = () => {}
    console.log = () => {}
    globalThis.fetch = async (u, init) => String(u).startsWith('http://127.0.0.1') ? realFetch(u, init) : net(String(u), init)
    const dir = await mkdtemp(join(tmpdir(), 'bridge-n5-'))
    const store = new PersistentStore(dir)
    await store.open()
    const tracker = makeTracker({})
    const r = await authRig({ store, tracker, config: { x402: { enabled: true, payTo: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', endpoints: { 'POST:/v1/tx': 1000 } } } })
    cleanups.push(async () => { await r.stop(); await store.close(); await rm(dir, { recursive: true, force: true }) })
    // the route's answer is bigger than a signed response may be
    const orig = r.server._handleRequest.bind(r.server)
    r.server._handleRequest = async (req, res) => {
      if (req._brc104Inner) { const end = res.end.bind(res); res.end = (c) => { if (res.statusCode === 200) res.write(Buffer.alloc(5 * 1024 * 1024)); return end(c) } }
      return orig(req, res)
    }
    const wallet = new TestWallet(walletKey(0x53), { onFunding: (h, root) => { tracker.roots[h] = root } })
    // the client refuses an unsigned 502 (it throws); the payment was taken before that
    await assert.rejects(new AuthFetch(wallet).fetch(`${r.base}/v1/tx`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rawTx: userTx(7).toHex() }) }), /Paid request/) // the client pays again on each retry
    await sleep(50)
    const recs = await store.getReceiveRecords()
    assert.ok(recs.length >= 1)
    for (const rec of recs) {
      assert.equal(rec.state, 'accepted')
      assert.equal(rec.outcome, 'failed-after-payment')
      assert.equal(rec.httpStatus, 502)
    }
  })
})
