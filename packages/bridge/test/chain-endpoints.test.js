import { describe, it, beforeEach, afterEach } from 'node:test'
import { EventEmitter } from 'node:events'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { BlockHeadersService } from '@bsv/sdk'
import { PersistentStore } from '../lib/persistent-store.js'
import { LocalChainTracker } from '../lib/chain-tracker.js'
import { StatusServer } from '../lib/status-server.js'
import { BridgeChainTracker } from '../../sdk/lib/bridge-chain-tracker.js'
import { REAL_CHECKPOINT, REAL_HEADERS, EASY_CHECKPOINT, mineChain } from './helpers/chain-fixtures.js'
import { inproc, sdkHttpClient } from './helpers/inproc.js'

let store, dir
const fresh = Math.floor(Date.now() / 1000) - 600

async function build ({ checkpoint, headers, config = {}, peers = 3 }) {
  dir = await mkdtemp(join(tmpdir(), 'bridge-ce-'))
  store = new PersistentStore(dir)
  await store.open()
  const tracker = new LocalChainTracker({ store, checkpoint })
  await tracker.ingest(headers)
  const server = new StatusServer({
    config: { pubkeyHex: 'aa'.repeat(33), ...config },
    chainTracker: tracker,
    bsvNodeClient: Object.assign(new EventEmitter(), { connectedCount: peers })
  })
  return { tracker, server }
}


describe('chain tracker routes', () => {
  afterEach(async () => {
    if (store) await store.close()
    if (dir) await rm(dir, { recursive: true, force: true })
    store = null
  })

  it('verify: CONFIRMED, INVALID and UNABLE_TO_VERIFY per entry and overall', async () => {
    const { server } = await build({ checkpoint: REAL_CHECKPOINT, headers: REAL_HEADERS })
    const post = (entries) => inproc(server, { method: 'POST', url: '/api/v1/chain/merkleroot/verify', body: JSON.stringify(entries) })
    let r = await post([{ blockHeight: 2, merkleRoot: REAL_HEADERS[1].merkleRoot }])
    assert.equal(r.status, 200)
    assert.equal(r.json().confirmationState, 'CONFIRMED')
    assert.equal(r.json().confirmations[0].blockHash, REAL_HEADERS[1].hash)
    r = await post([{ blockHeight: 2, merkleRoot: '00'.repeat(32) }])
    assert.equal(r.json().confirmationState, 'INVALID')
    assert.equal(r.json().confirmations[0].confirmation, 'INVALID')
    r = await post([{ blockHeight: 99, merkleRoot: '00'.repeat(32) }])
    assert.equal(r.json().confirmationState, 'UNABLE_TO_VERIFY')
    r = await post([{ blockHeight: 1, merkleRoot: REAL_HEADERS[0].merkleRoot }, { blockHeight: 99, merkleRoot: '11'.repeat(32) }])
    assert.equal(r.json().confirmationState, 'UNABLE_TO_VERIFY')
    r = await post([{ blockHeight: 1, merkleRoot: REAL_HEADERS[0].merkleRoot }, { blockHeight: 2, merkleRoot: '11'.repeat(32) }])
    assert.equal(r.json().confirmationState, 'INVALID')
  })

  it('verify: bad bodies and the batch cap', async () => {
    const { server } = await build({ checkpoint: REAL_CHECKPOINT, headers: REAL_HEADERS, config: { chainTracker: { maxBatch: 2 } } })
    const post = (body) => inproc(server, { method: 'POST', url: '/api/v1/chain/merkleroot/verify', body })
    assert.equal((await post('not json')).status, 400)
    assert.equal((await post('{}')).status, 400)
    assert.equal((await post(JSON.stringify([{ blockHeight: 'x', merkleRoot: 'aa' }]))).status, 400)
    const e = { blockHeight: 1, merkleRoot: REAL_HEADERS[0].merkleRoot }
    assert.equal((await post(JSON.stringify([e, e, e]))).status, 413)
  })

  it('tip: header fields, then 503 when stale, and 503 with too few peers', async () => {
    const chain = mineChain(EASY_CHECKPOINT, 3, { timestamp: fresh })
    let b = await build({ checkpoint: EASY_CHECKPOINT, headers: chain })
    let r = await inproc(b.server, { url: '/api/v1/chain/tip/longest' })
    assert.equal(r.status, 200)
    assert.equal(r.json().height, 1003)
    assert.equal(r.json().hash, chain[2].hash)
    assert.equal(r.json().peers, 3)
    assert.equal(typeof r.json().validatedAt, 'number')
    await store.close(); await rm(dir, { recursive: true, force: true })

    b = await build({ checkpoint: EASY_CHECKPOINT, headers: chain, peers: 0 })
    r = await inproc(b.server, { url: '/api/v1/chain/tip/longest' })
    assert.equal(r.status, 503)
    await store.close(); await rm(dir, { recursive: true, force: true })

    b = await build({ checkpoint: REAL_CHECKPOINT, headers: REAL_HEADERS }) // 2009 headers: stale
    r = await inproc(b.server, { url: '/api/v1/chain/tip/longest' })
    assert.equal(r.status, 503)
    await store.close(); await rm(dir, { recursive: true, force: true })

    b = await build({ checkpoint: EASY_CHECKPOINT, headers: [] })
    r = await inproc(b.server, { url: '/api/v1/chain/tip/longest' })
    assert.equal(r.status, 503)
  })

  it('header by height: found, and 404 when not validated', async () => {
    const { server } = await build({ checkpoint: REAL_CHECKPOINT, headers: REAL_HEADERS })
    let r = await inproc(server, { url: '/chain/header/2' })
    assert.equal(r.status, 200)
    assert.equal(r.json().hash, REAL_HEADERS[1].hash)
    assert.equal(r.json().nonce, REAL_HEADERS[1].nonce)
    assert.equal((await inproc(server, { url: '/chain/header/0' })).status, 404)
    assert.equal((await inproc(server, { url: '/chain/header/77' })).status, 404)
  })

  it('is on by default and answers 404 when config.chainTracker.enabled is false', async () => {
    const off = await build({ checkpoint: REAL_CHECKPOINT, headers: REAL_HEADERS, config: { chainTracker: { enabled: false } } })
    assert.equal((await inproc(off.server, { url: '/chain/header/2' })).status, 404)
    const r = await inproc(off.server, { method: 'POST', url: '/api/v1/chain/merkleroot/verify', body: '[]' })
    assert.equal(r.status, 404)
  })

  it('a bridge with no tracker (older wiring) answers 404', async () => {
    const server = new StatusServer({ config: {} })
    assert.equal((await inproc(server, { url: '/chain/header/2' })).status, 404)
  })

  it('rate limits per source address', async () => {
    const { server } = await build({ checkpoint: REAL_CHECKPOINT, headers: REAL_HEADERS, config: { chainTracker: { ratePerMinute: 60 } } })
    let limited = 0
    for (let i = 0; i < 30; i++) {
      const r = await inproc(server, { url: '/chain/header/2', remoteAddress: '203.0.113.9' })
      if (r.status === 429) limited++
    }
    assert.ok(limited > 0)
    assert.equal((await inproc(server, { url: '/chain/header/2', remoteAddress: '203.0.113.10' })).status, 200)
  })

  describe('conformance with the real @bsv/sdk', () => {
    it('BlockHeadersService: isValidRootForHeight true, false, and currentHeight', async () => {
      const chain = mineChain(EASY_CHECKPOINT, 3, { timestamp: fresh })
      const { server } = await build({ checkpoint: EASY_CHECKPOINT, headers: chain })
      const svc = new BlockHeadersService('http://bridge.test', { httpClient: sdkHttpClient(server) })
      assert.equal(await svc.isValidRootForHeight(chain[1].merkleRoot, 1002), true)
      assert.equal(await svc.isValidRootForHeight('00'.repeat(32), 1002), false)
      assert.equal(await svc.isValidRootForHeight(chain[1].merkleRoot, 5000), false) // unknown height: SDK cannot tell
      assert.equal(await svc.currentHeight(), 1003)
    })

    it('BlockHeadersService: currentHeight rejects while the tip is stale', async () => {
      const { server } = await build({ checkpoint: REAL_CHECKPOINT, headers: REAL_HEADERS })
      const svc = new BlockHeadersService('http://bridge.test', { httpClient: sdkHttpClient(server) })
      await assert.rejects(svc.currentHeight())
    })

    it('BridgeChainTracker tells unknown from wrong, and uses a fallback when given', async () => {
      const chain = mineChain(EASY_CHECKPOINT, 3, { timestamp: fresh })
      const { server } = await build({ checkpoint: EASY_CHECKPOINT, headers: chain })
      const fetchImpl = async (url, o = {}) => {
        const u = new URL(url)
        const r = await inproc(server, { method: o.method || 'GET', url: u.pathname, headers: o.headers || {}, body: o.body || null })
        return { ok: r.status < 300, status: r.status, json: async () => r.json() }
      }
      const t = new BridgeChainTracker('http://bridge.test', { fetch: fetchImpl })
      assert.equal(await t.isValidRootForHeight(chain[0].merkleRoot, 1001), true)
      assert.equal(await t.isValidRootForHeight('00'.repeat(32), 1001), false)
      await assert.rejects(t.isValidRootForHeight(chain[0].merkleRoot, 9999), { code: 'UNKNOWN_HEIGHT' })
      assert.equal(await t.currentHeight(), 1003)
      const t2 = new BridgeChainTracker('http://bridge.test', { fetch: fetchImpl, fallback: { isValidRootForHeight: async () => 'fallback' } })
      assert.equal(await t2.isValidRootForHeight('aa'.repeat(32), 9999), 'fallback')
    })
  })
})
