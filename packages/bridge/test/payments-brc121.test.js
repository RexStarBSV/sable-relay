import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { rm } from 'node:fs/promises'
import { PrivateKey, ARC } from '@bsv/sdk'
import { inproc, sdkHttpClient } from './helpers/inproc.js'
import { buildPayment, userTx, bridgePub, payerKey, makeTracker } from './helpers/pay-fixtures.js'
import { payRig, sleep, PAYTO } from './helpers/pay-rig.js'
import { arcSays, arcAccepts, offline } from './helpers/net-mock.js'
import { SimulatedCrash } from '../lib/payments-brc.js'
import { PersistentStore } from '../lib/persistent-store.js'
import { TestWallet, walletKey } from './helpers/pay-wallet.js'
import { chainFixture } from './helpers/block-fixtures.js'
import { payingHttpClient } from '../../sdk/lib/index.js'

const realFetch = globalThis.fetch
const origError = console.error
const origLog = console.log
let rigs = []
let upstream = arcAccepts // fn(url, init) => Response-like; the default ARC accepts (a payment counts only on ARC or WoC, never on P2P)
afterEach(async () => {
  globalThis.fetch = realFetch
  console.error = origError
  console.log = origLog
  upstream = arcAccepts
  for (const r of rigs) await r.close()
  rigs = []
})

async function rig (o = {}) {
  console.error = () => {}
  console.log = () => {}
  globalThis.fetch = async (u, init) => {
    return upstream(String(u), init)
  }
  const r = await payRig(o)
  rigs.push(r)
  return r
}

const utx = userTx(1)
const utxHex = utx.toHex()
const utxId = utx.id('hex')

const postTx = (server, headers = {}, tx = utxHex, path = '/v1/tx') => inproc(server, {
  method: 'POST',
  url: path,
  headers: { 'Content-Type': 'application/json', ...headers },
  body: JSON.stringify(path === '/v1/tx' || path === '/api/broadcast' ? { rawTx: tx } : { rawHex: tx })
})

/** A tracker that knows the funding block of a payment. */
const trackerFor = (p) => makeTracker({ [p.height]: p.root })

describe('BRC-121 payments', () => {
  it('no payment: 402 with the offer headers and the existing x402 body, byte for byte', async () => {
    const r = await rig()
    const res = await postTx(r.server)
    assert.equal(res.status, 402)
    assert.equal(res.headers['x-bsv-sats'], '1000')
    assert.equal(res.headers['x-bsv-server'], bridgePub)
    // a server with no BRC schemes answers with the legacy gate only
    const legacy = await rig({ config: { payments: { brc121: false, brc105: false } } })
    const old = await postTx(legacy.server)
    assert.equal(old.status, 402)
    assert.equal(old.headers['x-bsv-sats'], undefined)
    assert.equal(res.text, old.text)
    assert.equal(JSON.parse(res.text).error, 'payment_required')
  })

  it('legacy402Body: false gives an empty body (strict BRC-121)', async () => {
    const r = await rig({ config: { payments: { legacy402Body: false } } })
    const res = await postTx(r.server)
    assert.equal(res.status, 402)
    assert.equal(res.text, '')
    assert.equal(res.headers['x-bsv-sats'], '1000')
  })

  it('a valid payment is taken, broadcast and served; receipt, record and outcome are kept', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p) })
    const res = await postTx(r.server, p.headers)
    assert.equal(res.status, 200, res.text)
    assert.equal(res.headers['x-bsv-payment-satoshis-paid'], '1000')
    assert.equal(res.json().txid, utxId)
    // the payment first, then the user's transaction
    assert.equal(r.t.p2p[0], p.tx.toHex())
    assert.equal(r.t.p2p[1], utxHex)
    await sleep(20)
    const rec = await r.store.getReceiveRecord(p.txid, 0)
    assert.equal(rec.state, 'accepted')
    assert.equal(rec.scheme, 'brc121')
    assert.equal(rec.derivationPrefix, p.nonce)
    assert.equal(rec.derivationSuffix, p.suffix)
    assert.equal(rec.senderIdentityKey, payerKey.toPublicKey().toString())
    assert.equal(rec.outcome, 'served')
    assert.equal(rec.httpStatus, 200)
    assert.equal(rec.rawHex, p.tx.toHex())
    assert.equal((await r.store._paymentReceipts.get(`u!${p.txid}`)).status, 'receipt')
  })

  it('overpayment is accepted and kept', async () => {
    const p = await buildPayment({ sats: 5000 })
    const r = await rig({ tracker: trackerFor(p) })
    const res = await postTx(r.server, p.headers)
    assert.equal(res.status, 200)
    assert.equal(res.headers['x-bsv-payment-satoshis-paid'], '5000')
  })

  it('Atomic BEEF is accepted too', async () => {
    const p = await buildPayment({ sats: 1000, atomic: true })
    const r = await rig({ tracker: trackerFor(p) })
    assert.equal((await postTx(r.server, p.headers)).status, 200)
  })

  it('the operator secret skips the gate', async () => {
    const r = await rig()
    assert.equal((await postTx(r.server, { Authorization: 'Bearer s3cret' })).status, 200)
  })

  describe('each step fails alone with its reason, and nothing is left behind', () => {
    const expectFail = async (headers, reason, opts = {}) => {
      const p = opts.p
      const r = await rig({ tracker: p ? trackerFor(p) : undefined, ...(opts.rig || {}) })
      if (opts.pre) await opts.pre(r)
      const res = await postTx(r.server, headers)
      assert.equal(res.status, opts.status || 402, res.text)
      assert.equal(res.json().error, reason)
      assert.equal(res.headers['x-bsv-sats'], '1000') // the offer again
      assert.deepEqual(r.t.p2p, [])
      if (p) {
        assert.equal(await r.store.getReceiveRecord(p.txid, p.vout), null)
        assert.equal((await r.store.claimTxid(p.txid, { routeKey: 'x', price: 1, createdAt: Date.now() })).ok, true) // no claim left
      }
      return r
    }

    it('step 1: every one of the five headers is required', async () => {
      const p = await buildPayment({ sats: 1000 })
      for (const h of Object.keys(p.headers)) {
        const { [h]: _, ...rest } = p.headers
        await expectFail(rest, 'missing_headers', { p })
      }
    })

    it('step 1: a header sent twice, a bad nonce, vout, sender', async () => {
      const p = await buildPayment({ sats: 1000 })
      await expectFail({ ...p.headers, 'x-bsv-nonce': [p.nonce, p.nonce] }, 'duplicate_header', { p })
      await expectFail({ ...p.headers, 'x-bsv-nonce': 'a'.repeat(129) }, 'bad_nonce', { p })
      await expectFail({ ...p.headers, 'x-bsv-nonce': 'not base64!' }, 'bad_nonce', { p })
      for (const v of ['1000', '-1', 'abc', '1.5', ' ', '0x1']) await expectFail({ ...p.headers, 'x-bsv-vout': v }, 'bad_vout', { p })
      await expectFail({ ...p.headers, 'x-bsv-sender': '04' + '11'.repeat(32) }, 'bad_sender', { p })
      await expectFail({ ...p.headers, 'x-bsv-sender': '02' + 'zz'.repeat(32) }, 'bad_sender', { p })
      await expectFail({ ...p.headers, 'x-bsv-sender': '02' + '00'.repeat(32) }, 'bad_sender', { p })
    })

    it('step 2: the time window is 30 seconds either way', async () => {
      const NOW = 1_800_000_000_000
      for (const [delta, ok] of [[29000, true], [-29000, true], [31000, false], [-31000, false]]) {
        const p = await buildPayment({ sats: 1000, time: NOW + delta })
        const r = await rig({ tracker: trackerFor(p) })
        r.server._paymentVerifier.now = () => NOW
        const res = await postTx(r.server, p.headers)
        if (ok) assert.equal(res.status, 200, `delta ${delta}`)
        else { assert.equal(res.status, 402); assert.equal(res.json().error, 'time_out_of_window') }
      }
      const p = await buildPayment({ sats: 1000 })
      await expectFail({ ...p.headers, 'x-bsv-time': 'soon' }, 'bad_time', { p })
      await expectFail({ ...p.headers, 'x-bsv-time': '' }, 'bad_time', { p })
    })

    it('step 3: not base64, not BEEF, a raw transaction, a truncated BEEF, too big', async () => {
      const p = await buildPayment({ sats: 1000 })
      await expectFail({ ...p.headers, 'x-bsv-beef': '***' }, 'bad_beef', { p })
      await expectFail({ ...p.headers, 'x-bsv-beef': Buffer.from('hello world').toString('base64') }, 'invalid_beef', { p })
      await expectFail({ ...p.headers, 'x-bsv-beef': Buffer.from(p.tx.toBinary()).toString('base64') }, 'beef_required', { p })
      const beef = Buffer.from(p.beefBase64, 'base64')
      await expectFail({ ...p.headers, 'x-bsv-beef': beef.subarray(0, beef.length - 3).toString('base64') }, 'invalid_beef', { p })
      await expectFail({ ...p.headers, 'x-bsv-beef': Buffer.concat([beef, Buffer.from([0])]).toString('base64') }, 'invalid_beef', { p })
      await expectFail({ ...p.headers, 'x-bsv-beef': Buffer.alloc(60000, 1).toString('base64') }, 'bad_beef', { p })
    })

    it('steps 4 and 5: wrong vout, wrong derivation, right key in a wrong template, one satoshi short, wrong sender', async () => {
      const p = await buildPayment({ sats: 1000, decoy: true })
      await expectFail({ ...p.headers, 'x-bsv-vout': '0' }, 'wrong_script', { p })
      await expectFail({ ...p.headers, 'x-bsv-vout': '2' }, 'wrong_script', { p }) // the change output
      await expectFail({ ...p.headers, 'x-bsv-vout': '7' }, 'no_such_output', { p })
      const q = await buildPayment({ sats: 1000 })
      await expectFail({ ...q.headers, 'x-bsv-nonce': 'b3RoZXI=' }, 'wrong_script', { p: q })
      await expectFail({ ...q.headers, 'x-bsv-time': String(q.time + 1) }, 'wrong_script', { p: q })
      await expectFail({ ...q.headers, 'x-bsv-sender': PrivateKey.fromString('44'.repeat(32)).toPublicKey().toString() }, 'wrong_script', { p: q })
      const pk = await buildPayment({ sats: 1000, template: 'p2pk' })
      await expectFail(pk.headers, 'wrong_script', { p: pk })
      const short = await buildPayment({ sats: 999 })
      await expectFail(short.headers, 'insufficient_payment', { p: short })
    })

    it('step 7: a bad signature, a root that contradicts the header, a height the tracker cannot know (spv-only)', async () => {
      const bad = await buildPayment({ sats: 1000, badSignature: true })
      await expectFail(bad.headers, 'invalid_payment', { p: bad })
      const p = await buildPayment({ sats: 1000 })
      const wrong = makeTracker({ [p.height]: 'ee'.repeat(32) })
      await expectFail(p.headers, 'invalid_payment', { p, rig: { tracker: wrong } })
      await expectFail(p.headers, 'ancestor_height_not_covered', { p, rig: { tracker: makeTracker({}), config: { payments: { acceptance: 'spv-only' } } } })
    })
  })

  describe('a height the tracker cannot know: spv-or-arc needs a strong upstream status', () => {
    const arcSays = (status, log) => (url, init) => {
      log.push(url)
      if (url.includes('arc.gorillapool.io')) return { ok: true, status: 200, json: async () => ({ txStatus: status }), text: async () => '' }
      return { ok: false, status: 500, text: async () => 'no', json: async () => ({}) }
    }

    it('ACCEPTED_BY_NETWORK is taken; P2P is not trusted for this payment', async () => {
      const p = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: makeTracker({}) })
      const urls = []
      upstream = arcSays('ACCEPTED_BY_NETWORK', urls)
      const res = await postTx(r.server, p.headers)
      assert.equal(res.status, 200, res.text)
      assert.ok(urls.length >= 1)
      // P2P may run for propagation, but acceptance came from ARC: with no ARC the same payment is refused (below)
      assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'accepted')
    })

    it('SENT_TO_NETWORK is not strong enough: refused, payer keeps the coins, record kept as not-broadcast', async () => {
      const p = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: makeTracker({}) })
      upstream = arcSays('SENT_TO_NETWORK', [])
      const res = await postTx(r.server, p.headers)
      assert.equal(res.status, 402)
      assert.equal(res.json().error, 'payment_not_accepted')
      const rec = await r.store.getReceiveRecord(p.txid, 0)
      assert.equal(rec.state, 'not-broadcast')
      assert.equal((await r.store.claimTxid(p.txid, { routeKey: 'x', price: 1, createdAt: Date.now() })).ok, true) // claim released
    })

    it('no tracker at all behaves the same (every root is unknown)', async () => {
      const p = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: null })
      upstream = arcSays('MINED', [])
      assert.equal((await postTx(r.server, p.headers)).status, 200)
    })
  })

  it('no network path accepts: 402 payment_not_accepted, record not-broadcast, claim released, retry works', async () => {
    const p = await buildPayment({ sats: 1000 })
    const r = await rig({ tracker: trackerFor(p) })
    upstream = offline // no network path at all
    const first = await postTx(r.server, p.headers)
    assert.equal(first.status, 402)
    assert.equal(first.json().error, 'payment_not_accepted')
    assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'not-broadcast')
    upstream = arcAccepts
    const again = await postTx(r.server, p.headers)
    assert.equal(again.status, 200)
    assert.equal((await r.store.getReceiveRecord(p.txid, 0)).state, 'accepted')
  })

  describe('one txid buys once, under every scheme and route', () => {
    it('the same headers a second time are refused and broadcast nothing', async () => {
      const p = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: trackerFor(p) })
      assert.equal((await postTx(r.server, p.headers)).status, 200)
      const n = r.t.p2p.length
      const other = userTx(2) // a different request with the captured headers
      const res = await postTx(r.server, p.headers, other.toHex())
      assert.equal(res.status, 402)
      assert.equal(res.json().error, 'already_used')
      assert.equal(r.t.p2p.length, n)
    })

    it('two at once: exactly one is served', async () => {
      const p = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: trackerFor(p) })
      const res = await Promise.all([postTx(r.server, p.headers, userTx(3).toHex()), postTx(r.server, p.headers, userTx(4).toHex()), postTx(r.server, p.headers, userTx(5).toHex())])
      assert.deepEqual(res.map(x => x.status).sort(), [200, 402, 402])
      assert.equal(r.t.p2p.filter(h => h === p.tx.toHex()).length, 1)
    })

    it('the payment txid as an x402 proof after BRC-121 use is refused', async () => {
      const p = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: trackerFor(p) })
      assert.equal((await postTx(r.server, p.headers)).status, 200)
      const res = await postTx(r.server, { 'x-402-proof': p.txid }, userTx(6).toHex(), '/broadcast')
      assert.equal(res.status, 402)
      assert.equal(res.json().error, 'already_used')
    })

    it('a txid already used as an x402 proof cannot be presented as a BRC-121 payment', async () => {
      const p = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: trackerFor(p) })
      await r.store.claimTxid(p.txid, { routeKey: 'POST:/broadcast', price: 1000, createdAt: Date.now() })
      await r.store.finalizePayment(p.txid, { txid: p.txid })
      const res = await postTx(r.server, p.headers)
      assert.equal(res.status, 402)
      assert.equal(res.json().error, 'already_used')
      assert.deepEqual(r.t.p2p, [])
    })

    it('more than one scheme on a request: 400 ambiguous_payment', async () => {
      const p = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: trackerFor(p) })
      const res = await postTx(r.server, { ...p.headers, 'x-402-proof': p.txid })
      assert.equal(res.status, 400)
      assert.equal(res.json().error, 'ambiguous_payment')
      const res2 = await postTx(r.server, { ...p.headers, 'x-bsv-payment': '{}' })
      assert.equal(res2.status, 400)
    })
  })

  describe('crash windows (injected; a dead process runs no cleanup)', () => {
    /** Run a request that dies at `point`, then restart on the same directory. */
    const crashAt = async (point) => {
      const p = await buildPayment({ sats: 1000 })
      const r1 = await rig({ tracker: trackerFor(p) })
      r1.server._paymentVerifier.crashPoint = (pt) => { if (pt === point) throw new SimulatedCrash(pt) }
      const res = await postTx(r1.server, p.headers)
      assert.equal(res.status, 500)
      const dir = r1.dir
      const p2pBefore = r1.t.p2p.slice()
      await r1.store.close()
      await sleep(5)
      // restart: same directory, stale claims swept as the server does at start
      const store2 = new PersistentStore(dir)
      await store2.open()
      await store2.cleanupStaleClaims(1)
      return { p, store2, dir, p2pBefore, r1 }
    }
    const reopenServer = async (p, dir, store2) => {
      await store2.close()
      const r2 = await rig({ dir, tracker: trackerFor(p) })
      rigs[rigs.length - 1].close = async () => { await r2.store.close().catch(() => {}) } // dir removed by r1
      return r2
    }

    it('after the claim: nothing recorded, claim swept, the same payment works on retry', async () => {
      const { p, store2, dir, r1 } = await crashAt('claim')
      assert.equal(await store2.getReceiveRecord(p.txid, 0), null)
      const r2 = await reopenServer(p, dir, store2)
      assert.equal((await postTx(r2.server, p.headers)).status, 200)
      assert.equal((await r2.store.getReceiveRecord(p.txid, 0)).state, 'accepted')
      assert.deepEqual(r1.t.p2p, [])
    })

    it('after the record: the record survives as verified; nothing was broadcast; retry serves once', async () => {
      const { p, store2, dir, r1 } = await crashAt('record')
      assert.equal((await store2.getReceiveRecord(p.txid, 0)).state, 'verified')
      assert.deepEqual(r1.t.p2p, [])
      const r2 = await reopenServer(p, dir, store2)
      assert.equal((await postTx(r2.server, p.headers)).status, 200)
      assert.equal(r2.t.p2p.filter(h => h === p.tx.toHex()).length, 1)
      assert.equal((await r2.store.getReceiveRecord(p.txid, 0)).state, 'accepted')
    })

    it('after the broadcast: the record stays verified with the raw transaction; a replay after the window is refused', async () => {
      const { p, store2, dir, p2pBefore } = await crashAt('broadcast')
      const rec = await store2.getReceiveRecord(p.txid, 0)
      assert.equal(rec.state, 'verified')
      assert.equal(rec.rawHex, p.tx.toHex()) // enough to spend the coins
      assert.equal(p2pBefore[0], p.tx.toHex())
      const r2 = await reopenServer(p, dir, store2)
      r2.server._paymentVerifier.now = () => Date.now() + 40000
      const res = await postTx(r2.server, p.headers)
      assert.equal(res.status, 402)
      assert.equal(res.json().error, 'time_out_of_window')
    })

    it('after the final batch: receipt, accepted record and no second service', async () => {
      const { p, store2, dir } = await crashAt('finalize')
      assert.equal((await store2.getReceiveRecord(p.txid, 0)).state, 'accepted')
      const r2 = await reopenServer(p, dir, store2)
      const res = await postTx(r2.server, p.headers, userTx(30).toHex()) // another request: the first one's retries are covered by grace
      assert.equal(res.status, 402)
      assert.equal(res.json().error, 'already_used')
    })
  })

  describe('grace window: a payment covers every attempt for the same txid', () => {
    it('/v1/tx: a retry for the same txid is free, another txid is not, after the window it is not', async () => {
      const p = await buildPayment({ sats: 1000 })
      let userOk = false
      const r = await rig({ tracker: trackerFor(p), p2p: (hex) => hex !== utxHex || userOk })
      // ARC takes the payment, and the user's transaction only once userOk
      upstream = (url, init) => (!userOk && init && init.body && Buffer.from(init.body).toString('hex') === utxHex) ? arcSays(null)(url, init) : arcAccepts(url, init)
      const first = await postTx(r.server, p.headers)
      assert.equal(first.status, 503) // paid, but no path took the user's transaction
      await sleep(20)
      const rec = await r.store.getReceiveRecord(p.txid, 0)
      assert.equal(rec.state, 'accepted')
      assert.equal(rec.outcome, 'failed-after-payment')
      assert.equal(rec.httpStatus, 503)
      userOk = true
      const retry = await postTx(r.server, {}) // no payment at all
      assert.equal(retry.status, 200, retry.text)
      assert.equal((await postTx(r.server, {}, userTx(9).toHex())).status, 402)
      // a second transaction's retries are not covered by the first payment
      const store = r.store
      const key = `a!POST:/v1/tx!${utxId}`
      const v = await store._paymentReceipts.get(key)
      await store._paymentReceipts.put(key, { ...v, paidAt: Date.now() - 3601000 })
      assert.equal((await postTx(r.server, {})).status, 402)
    })

    it('the legacy routes get the same rule', async () => {
      const p1 = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: trackerFor(p1) })
      const a = userTx(11).toHex()
      assert.equal((await postTx(r.server, p1.headers, a, '/broadcast')).status, 200)
      assert.equal((await postTx(r.server, {}, a, '/broadcast')).status, 200)
      assert.equal((await postTx(r.server, {}, userTx(12).toHex(), '/broadcast')).status, 402)
      const p2 = await buildPayment({ sats: 1000 })
      r.tracker.roots[p2.height] = p2.root
      const b = userTx(13).toHex()
      assert.equal((await postTx(r.server, p2.headers, b, '/api/broadcast')).status, 200)
      assert.equal((await postTx(r.server, {}, b, '/api/broadcast')).status, 200)
      assert.equal((await postTx(r.server, {}, b, '/broadcast')).status, 402) // another route
    })

    it('a request with no payment and no known txid is still refused', async () => {
      const r = await rig()
      assert.equal((await inproc(r.server, { method: 'POST', url: '/v1/tx', body: 'junk' })).status, 402)
      assert.equal((await inproc(r.server, { method: 'POST', url: '/broadcast', headers: { 'Content-Type': 'application/json' }, body: '{"rawHex":"zz"}' })).status, 402)
    })

  })

  describe('the existing x402 flow runs unchanged through the combined gate', () => {
    // A transaction paying PAYTO, served by a stubbed explorer so the gate's fetch needs no network.
    async function x402Tx (sats, seed = 1) {
      const { Transaction, P2PKH, UnlockingScript } = await import('@bsv/sdk')
      const tx = new Transaction()
      tx.addInput({ sourceTXID: Buffer.alloc(32, seed + 80).toString('hex'), sourceOutputIndex: 0, unlockingScript: UnlockingScript.fromASM('OP_0'), sequence: 0xffffffff })
      tx.addOutput({ lockingScript: new P2PKH().lock(PAYTO), satoshis: sats })
      return tx
    }

    // The proof tx is served by a strong source (the explorer), never by the mesh mempool.
    async function strongSource (server, txs) {
      const { Transaction } = await import('@bsv/sdk')
      server._fetchProvider = async (u) => {
        const t = txs.find(x => u.endsWith('/' + x.id('hex')))
        if (!t) return { ok: false, status: 404 }
        const d = Transaction.fromHex(t.toHex())
        return { ok: true, status: 200, json: async () => ({ txid: t.id('hex'), vout: d.outputs.map(o => ({ value: o.satoshis / 1e8, scriptPubKey: { hex: o.lockingScript.toHex() } })) }) }
      }
    }

    it('proof accepted once, replay refused, short payment refused, bad format 400', async () => {
      const r = await rig()
      const good = await x402Tx(1500)
      r.t.mem = true
      const lo = await x402Tx(999, 2)
      await strongSource(r.server, [good, lo])
      const ok = await postTx(r.server, { 'x-402-proof': good.id('hex') })
      assert.equal(ok.status, 200, ok.text)
      const again = await postTx(r.server, { 'x-402-proof': good.id('hex') }, userTx(20).toHex())
      assert.equal(again.status, 402)
      assert.equal(again.json().error, 'already_used')
      const short = await postTx(r.server, { 'x-402-proof': lo.id('hex') }, userTx(21).toHex())
      assert.equal(short.json().error, 'insufficient_payment')
      assert.equal((await postTx(r.server, { 'x-402-proof': 'nothex' }, userTx(22).toHex())).status, 400)
    })

    it('an x402 payment covers retries of the same txid', async () => {
      const r = await rig()
      const good = await x402Tx(1500, 3)
      await strongSource(r.server, [good])
      assert.equal((await postTx(r.server, { 'x-402-proof': good.id('hex') })).status, 200)
      assert.equal((await postTx(r.server, {})).status, 200)
    })
  })

  describe('switches and modes', () => {
    it('brc121 off: no x-bsv offer, a BRC-121 attempt is told so; both off: the gate is the legacy one', async () => {
      const p = await buildPayment({ sats: 1000 })
      const r = await rig({ tracker: trackerFor(p), config: { payments: { brc121: false } } })
      const offer = await postTx(r.server)
      assert.equal(offer.headers['x-bsv-sats'], undefined)
      const res = await postTx(r.server, p.headers)
      assert.equal(res.status, 402)
      assert.equal(res.json().error, 'brc121_not_offered')
      const none = await rig({ config: { payments: { brc121: false, brc105: false } } })
      assert.equal(none.server._payGate, null)
    })

    it('a bridge that does not charge stays free; so does one with no key', async () => {
      const free = await rig({ config: { x402: undefined } })
      assert.equal((await inproc(free.server, { method: 'POST', url: '/v1/tx', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rawTx: utxHex }), remoteAddress: '127.0.0.1' })).status, 401) // arc access rule, as before: no gate, no payment
      assert.equal(free.server._payGate, null)
      const nokey = await rig({ config: { wif: undefined } })
      assert.equal(nokey.server._payGate, null)
      assert.ok(nokey.server._paymentGate) // the x402 gate stays
    })

    it('/status lists the schemes', async () => {
      const r = await rig()
      assert.deepEqual(r.server._paymentList(), ['x402', 'brc121', 'brc105'])
    })

    it('a header larger than the Node default is read when a BRC scheme is on', async () => {
      const r = await rig({ config: { statusBindAddress: '127.0.0.1' } })
      r.server._port = 0
      await r.server.start()
      const port = r.server._server.address().port
      try {
        const big = 'a'.repeat(30000)
        const res = await realFetch(`http://127.0.0.1:${port}/v1/tx`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-bsv-beef': big, 'x-bsv-sender': 'x', 'x-bsv-nonce': 'x', 'x-bsv-time': '1', 'x-bsv-vout': '0' }, body: JSON.stringify({ rawTx: utxHex }) })
        assert.equal(res.status, 402) // not 431
      } finally { await r.server.stop() }
    })
  })

  describe('conformance: the real SDK ARC class pays through payingHttpClient', () => {
    /** The SDK client shape, plus response headers (which payingHttpClient reads). */
    const headersClient = (server) => ({
      async request (url, options = {}) {
        const u = new URL(url)
        const body = options.data === undefined || options.data === null ? null : (typeof options.data === 'string' ? options.data : JSON.stringify(options.data))
        const r = await inproc(server, { method: options.method || 'GET', url: u.pathname + u.search, headers: options.headers || {}, body })
        let data
        try { data = JSON.parse(r.text) } catch { data = r.text }
        return { ok: r.status >= 200 && r.status <= 299, status: r.status, statusText: String(r.status), data, headers: r.headers }
      }
    })
    const setup = async (o = {}) => {
      const tracker = makeTracker({})
      const r = await rig({ tracker, ...o })
      const wallet = new TestWallet(walletKey(), { onFunding: (h, root) => { tracker.roots[h] = root } })
      return { r, wallet, tracker }
    }
    let child
    const getChild = async () => { if (!child) child = (await chainFixture()).child; return child }

    it('ARC.broadcast on a priced bridge: 402, the client pays once, the bridge takes the payment and the transaction', async () => {
      const tx = await getChild()
      const { r, wallet } = await setup()
      const arc = new ARC('http://bridge.test', { httpClient: payingHttpClient({ wallet, baseClient: headersClient(r.server) }) })
      const res = await arc.broadcast(tx)
      assert.equal(res.status, 'success', JSON.stringify(res))
      assert.equal(res.txid, tx.id('hex'))
      assert.equal(wallet.actions.length, 1)
      assert.equal(wallet.actions[0].options.randomizeOutputs, false)
      const recs = await r.store.getReceiveRecords()
      assert.equal(recs.length, 1)
      assert.equal(recs[0].state, 'accepted')
      assert.equal(recs[0].senderIdentityKey, (await wallet.getPublicKey({ identityKey: true })).publicKey)
      assert.ok(r.t.p2p.includes(tx.toHex()) || r.t.p2p.length >= 2)
      // the same transaction again inside the hour: the SDK sends it, the bridge takes it free, nothing is paid
      const again = await arc.broadcast(tx)
      assert.equal(again.status, 'success')
      assert.equal(wallet.actions.length, 1)
      assert.equal((await r.store.getReceiveRecords()).length, 1)
    })

    it('without the paying client the ARC class reports the 402', async () => {
      const tx = await getChild()
      const { r } = await setup()
      const arc = new ARC('http://bridge.test', { httpClient: sdkHttpClient(r.server) })
      const res = await arc.broadcast(tx)
      assert.equal(res.status, 'error')
      assert.equal(String(res.code), '402')
    })

    it('the client never pays twice: a 402 after paying is returned as it is', async () => {
      const tx = await getChild()
      upstream = arcSays(null)
      const { r, wallet } = await setup()
      const arc = new ARC('http://bridge.test', { httpClient: payingHttpClient({ wallet, baseClient: headersClient(r.server) }) })
      const res = await arc.broadcast(tx)
      assert.equal(res.status, 'error')
      assert.equal(wallet.actions.length, 1)
    })

    it('a price above the client limit is refused before anything is paid', async () => {
      const tx = await getChild()
      const { r, wallet } = await setup()
      const arc = new ARC('http://bridge.test', { httpClient: payingHttpClient({ wallet, maxSatoshis: 999, baseClient: headersClient(r.server) }) })
      const res = await arc.broadcast(tx)
      assert.equal(res.status, 'error')
      assert.equal(wallet.actions.length, 0)
    })

    it('a non-402 answer passes through untouched; a 402 without the offer headers too', async () => {
      const wallet = new TestWallet(walletKey())
      const client = payingHttpClient({ wallet, baseClient: { request: async () => ({ ok: false, status: 402, statusText: '402', data: 'x', headers: {} }) } })
      assert.equal((await client.request('http://x/y', {})).status, 402)
      assert.equal(wallet.actions.length, 0)
      const ok = payingHttpClient({ wallet, baseClient: { request: async () => ({ ok: true, status: 200, data: {} }) } })
      assert.equal((await ok.request('http://x/y', {})).status, 200)
      assert.throws(() => payingHttpClient({}), /needs a wallet/)
    })
  })
})
