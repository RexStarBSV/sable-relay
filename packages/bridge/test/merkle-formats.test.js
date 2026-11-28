import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { MerklePath, Transaction, Beef, BlockHeadersService } from '@bsv/sdk'
import { StatusServer } from '../lib/status-server.js'
import { PersistentStore } from '../lib/persistent-store.js'
import { LocalChainTracker } from '../lib/chain-tracker.js'
import { proofToMerklePath } from '../lib/merkle-formats.js'
import { fakeTxids, merkleRootOf, merkleProofOf, realTx } from './helpers/block-fixtures.js'
import { EASY_CHECKPOINT, mine } from './helpers/chain-fixtures.js'
import { inproc, sdkHttpClient } from './helpers/inproc.js'

const realFetch = globalThis.fetch
afterEach(() => { globalThis.fetch = realFetch })

/** Mock of the block-explorer calls the legacy /spv path makes. Anything else throws (no network). */
function mockExplorer ({ txid, blockhash, blockheight, txList, merkleroot, rawHex }) {
  globalThis.fetch = async (url) => {
    const u = String(url)
    const json = (body, ok = true, status = 200) => ({ ok, status, json: async () => body, text: async () => (typeof body === 'string' ? body : JSON.stringify(body)) })
    if (u.endsWith(`/tx/${txid}`)) return json({ blockhash, blockheight })
    if (u.endsWith(`/block/hash/${blockhash}`)) return json({ tx: txList, merkleroot })
    if (rawHex && u.endsWith(`/tx/${txid}/hex`)) return json(rawHex)
    throw new Error('network is not available in tests: ' + u)
  }
}

describe('/spv legacy answer', () => {
  it('is byte-identical without a format query (snapshot)', async () => {
    const txList = fakeTxids(5)
    const txid = txList[3]
    const merkleroot = merkleRootOf(txList)
    mockExplorer({ txid, blockhash: 'ab'.repeat(32), blockheight: 931204, txList, merkleroot })
    const server = new StatusServer({ config: {} })
    const r = await inproc(server, { url: `/spv/${txid}` })
    assert.equal(r.status, 200)
    assert.equal(r.headers['content-type'], 'application/json')
    assert.equal(r.text, SNAPSHOT)
    // and again from the cache
    const r2 = await inproc(server, { url: `/spv/${txid}` })
    assert.equal(r2.text, SNAPSHOT)
  })
})

describe('proofToMerklePath', () => {
  for (const n of [1, 2, 3, 5, 8, 1000]) {
    it(`block of ${n}: every sampled index gives the block root, and BRC-74 hex round-trips`, async () => {
      const ids = fakeTxids(n, `b${n}-`)
      const root = merkleRootOf(ids)
      const step = n > 50 ? 7 : 1
      const idxs = []
      for (let i = 0; i < n; i += step) idxs.push(i)
      if (idxs[idxs.length - 1] !== n - 1) idxs.push(n - 1)
      for (const i of idxs) {
        const mp = proofToMerklePath(ids[i], 800000, merkleProofOf(ids, i))
        assert.equal(mp.computeRoot(ids[i]), root, `index ${i}`)
        const back = MerklePath.fromHex(mp.toHex())
        assert.equal(back.blockHeight, 800000)
        assert.equal(back.computeRoot(ids[i]), root)
      }
    })
  }

  it('marks a duplicated last node with the duplicate flag (5 transactions, last index)', () => {
    const ids = fakeTxids(5)
    const mp = proofToMerklePath(ids[4], 1, merkleProofOf(ids, 4))
    assert.equal(mp.path[0][1].duplicate, true)
  })
})

const SNAPSHOT = '{"txid":"33026e312aa8c7803d00c26baa6574cc266d67291b79bd49922206d2319c72ef","blockHash":"abababababababababababababababababababababababababababababababab","height":931204,"merkleRoot":"eea7e80f56fa057cb3f2996fecdd0e02d6299810f87cf204ef3ca0402d0ebbdb","proof":{"nodes":["fd8d631a21ccc3c219572354cda462d1b4927bc0bf1905830b6d4d1d4d3a0479","d2f1fdae86edadb8001cf3d6e07049f783b00f382ed3ef3d142779db562aedf7","95732b0e691bf4d31640c53a31ed0e9c7ded54a912b489428b0f18e42b31d3fc"],"index":3},"source":"woc-computed"}'

describe('/spv formats', () => {
  let store, dir
  afterEach(async () => {
    if (store) await store.close()
    if (dir) await rm(dir, { recursive: true, force: true })
    store = null
  })

  const HEIGHT = 1002

  /** A block of 5 whose last transaction is a real one; a validated chain whose header at HEIGHT holds its root. */
  async function setup ({ config = {}, trackerRoot, withHeader = true } = {}) {
    dir = await mkdtemp(join(tmpdir(), 'bridge-spv-'))
    store = new PersistentStore(dir)
    await store.open()
    const tx = realTx(7)
    const txid = tx.id('hex')
    const ids = [...fakeTxids(4, 'blk'), txid]
    const root = merkleRootOf(ids)
    const tracker = new LocalChainTracker({ store, checkpoint: EASY_CHECKPOINT })
    if (withHeader) {
      const h1 = mine(1001, EASY_CHECKPOINT.hash)
      const h2 = mine(HEIGHT, h1.hash, { root: trackerRoot || root })
      const h3 = mine(1003, h2.hash)
      await tracker.ingest([h1, h2, h3])
    }
    await store.putTx(txid, tx.toHex())
    mockExplorer({ txid, blockhash: 'cd'.repeat(32), blockheight: HEIGHT, txList: ids, merkleroot: root })
    const server = new StatusServer({ config, store, chainTracker: tracker })
    const svc = new BlockHeadersService('http://bridge.test', { httpClient: sdkHttpClient(server) })
    return { server, tx, txid, root, svc }
  }

  it('format=bump adds a BRC-74 hex that MerklePath.verify accepts against the bridge tracker', async () => {
    const { server, txid, svc } = await setup()
    const r = await inproc(server, { url: `/spv/${txid}?format=bump` })
    assert.equal(r.status, 200)
    const j = r.json()
    assert.equal(j.source, 'woc-computed') // legacy fields stay
    assert.equal(j.rootChecked, true)
    const mp = MerklePath.fromHex(j.bump)
    assert.equal(await mp.verify(txid, svc), true)
  })

  it('format=beef: Transaction.fromHexBEEF + merklePath.verify, Beef.verify, and a tampered sibling fails', async () => {
    const { server, tx, txid, svc } = await setup()
    const r = await inproc(server, { url: `/spv/${txid}?format=beef` })
    assert.equal(r.status, 200, r.text)
    const j = r.json()
    assert.ok(j.beef.startsWith('0100beef'))
    const parsed = Transaction.fromHexBEEF(j.beef)
    assert.equal(parsed.id('hex'), txid)
    assert.equal(parsed.toHex(), tx.toHex())
    assert.equal(await parsed.merklePath.verify(txid, svc), true)
    assert.equal(await parsed.verify(svc), true) // verifies against the tracker, no network
    const beef = Beef.fromString(j.beef)
    assert.equal(await beef.verify(svc), true)
    const bad = Beef.fromString(j.beef)
    const sib = bad.bumps[0].path.flat().find(l => !l.txid && l.hash)
    sib.hash = (sib.hash[0] === 'a' ? 'b' : 'a') + sib.hash.slice(1)
    assert.equal(await bad.verify(svc), false)
  })

  it('format=atomic-beef parses as Atomic BEEF and verifies', async () => {
    const { server, txid, svc } = await setup()
    const j = (await inproc(server, { url: `/spv/${txid}?format=atomic-beef` })).json()
    assert.ok(j.atomicBeef.startsWith('01010101'))
    const parsed = Transaction.fromHexBEEF(j.atomicBeef)
    assert.equal(parsed.id('hex'), txid)
    assert.equal(await parsed.merklePath.verify(txid, svc), true)
  })

  it('binary answer with Accept: application/octet-stream carries the headers', async () => {
    const { server, txid } = await setup()
    const r = await inproc(server, { url: `/spv/${txid}?format=beef`, headers: { Accept: 'application/octet-stream' } })
    assert.equal(r.headers['content-type'], 'application/octet-stream')
    assert.equal(r.headers['x-block-height'], String(HEIGHT))
    assert.equal(r.headers['x-root-checked'], 'true')
    assert.equal(Transaction.fromBEEF([...r.buf]).id('hex'), txid)
  })

  it('answers 502 and serves no proof when the bridge header contradicts the root', async () => {
    const { server, txid } = await setup({ trackerRoot: 'ff'.repeat(32) })
    const r = await inproc(server, { url: `/spv/${txid}?format=bump` })
    assert.equal(r.status, 502)
    assert.match(r.json().error, /local header/)
  })

  it('rootChecked is null when the bridge has no validated header at that height', async () => {
    const { server, txid } = await setup({ withHeader: false })
    const j = (await inproc(server, { url: `/spv/${txid}?format=bump` })).json()
    assert.equal(j.rootChecked, null)
  })

  it('an unknown format value answers 400', async () => {
    const { server, txid } = await setup()
    assert.equal((await inproc(server, { url: `/spv/${txid}?format=nope` })).status, 400)
  })

  it('spv.formats = false turns the formats off: the legacy answer comes back unchanged', async () => {
    const { server, txid } = await setup({ config: { spv: { formats: false } } })
    const plain = await inproc(server, { url: `/spv/${txid}` })
    const asked = await inproc(server, { url: `/spv/${txid}?format=beef` })
    assert.equal(asked.text, plain.text)
    assert.equal(asked.json().beef, undefined)
  })

  it('the legacy answer with no query carries none of the new fields', async () => {
    const { server, txid } = await setup()
    const j = (await inproc(server, { url: `/spv/${txid}` })).json()
    assert.deepEqual(Object.keys(j), ['txid', 'blockHash', 'height', 'merkleRoot', 'proof', 'source'])
  })

  it('format=beef without a raw transaction available answers 502', async () => {
    const { server, txid } = await setup()
    await store.deleteTx(txid)
    const r = await inproc(server, { url: `/spv/${txid}?format=beef` })
    assert.equal(r.status, 502)
  })
})
