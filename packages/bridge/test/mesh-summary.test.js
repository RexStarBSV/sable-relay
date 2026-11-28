import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { mkdtempSync, existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { MeshSummary } from '../lib/mesh-summary.js'
import { StatusServer } from '../lib/status-server.js'

const sleep = (ms) => new Promise(r => setTimeout(r, ms))
const okRes = (body) => ({ ok: true, status: 200, headers: { get: () => 'application/json' }, text: async () => JSON.stringify(body), json: async () => body })
const statusOf = (n, extra = {}) => ({ bridge: { name: 'b' + n, pubkeyHex: 'pk' + n, version: '5.3.0', endpoint: 'ws://203.0.113.' + n + ':8333' }, peers: { connected: 2, list: [{ endpoint: 'ws://198.51.100.' + n + ':8333', connected: true }] }, headers: { bestHeight: 100 + n }, txs: { mempool: n }, ...extra })
const tmp = () => mkdtempSync(join(process.env.TMPDIR || tmpdir(), 'mesh-summary-'))
const quietCrawler = async () => null

describe('MeshSummary refresher', () => {
  it('keeps at most 3 peers in flight and never fetches one peer twice at once', async () => {
    let inflight = 0; let max = 0
    const perUrl = new Map()
    const urls = ['A', 'A', 'B', 'C', 'D', 'E', 'F'].map(x => 'http://' + x + '.test:9333')
    const ms = new MeshSummary({
      getBridges: () => urls.map(url => ({ url })),
      fetchPeer: async (u) => {
        inflight++; max = Math.max(max, inflight)
        perUrl.set(u, (perUrl.get(u) || 0) + 1)
        await sleep(15)
        inflight--
        return okRes(statusOf(1))
      },
      localCrawler: quietCrawler,
      options: { concurrency: 3 }
    })
    const p1 = ms.refresh(); const p2 = ms.refresh()
    assert.equal(p1, p2, 'a second refresh while one runs joins it')
    await p1
    assert.ok(max <= 3, 'max in flight ' + max)
    assert.equal(perUrl.get('http://A.test:9333/status'), 1, 'duplicate peer fetched once')
    assert.equal(ms.snapshot().bridges.length, 6)
  })

  it('records an error and keeps the last good status, served stale', async () => {
    let t = 1_000_000; let fail = false
    const ms = new MeshSummary({
      getBridges: () => [{ url: 'http://A.test:9333' }],
      fetchPeer: async () => { if (fail) throw new Error('timeout'); return okRes(statusOf(1)) },
      localCrawler: quietCrawler, now: () => t
    })
    await ms.refresh()
    fail = true; t += 200_000
    await ms.refresh()
    const e = ms.snapshot().bridges[0]
    assert.equal(e.error, 'timeout')
    assert.equal(e.status.headers.bestHeight, 101)
    assert.equal(e.stale, true)
    assert.equal(e.ageSec, 200)
  })

  it('persists, reloads after a restart and marks old entries stale', async () => {
    const file = join(tmp(), 'mesh-summary.json')
    let t = 5_000_000
    const mk = () => new MeshSummary({ getBridges: () => [{ url: 'http://A.test:9333', name: 'a' }], fetchPeer: async () => okRes(statusOf(2)), localCrawler: quietCrawler, filePath: file, now: () => t })
    const a = mk()
    await a.refresh()
    assert.ok(existsSync(file), 'written')
    assert.ok(!existsSync(file + '.tmp'), 'no temp file left')
    assert.equal(JSON.parse(readFileSync(file, 'utf8')).entries.length, 1)
    t += 300_000
    const b = mk() // a restart: loads before any fetch
    const e = b.snapshot().bridges[0]
    assert.equal(e.status.headers.bestHeight, 102)
    assert.equal(e.stale, true)
    assert.equal(e.ageSec, 300)
    // writes are at most every 30 s
    const c = mk(); c._dirty = true; c._lastSave = t
    assert.equal(c.save(), false)
    t += 31_000
    assert.equal(c.save(), true)
  })

  it('caps the response size', async () => {
    const ms = new MeshSummary({
      getBridges: () => Array.from({ length: 30 }, (_, i) => ({ url: 'http://h' + i + '.test:9333' })),
      fetchPeer: async () => okRes(statusOf(1, { peers: { connected: 40, list: Array.from({ length: 40 }, (_, i) => ({ endpoint: 'ws://198.51.100.' + i + ':8333' })) } })),
      localCrawler: quietCrawler, options: { maxResponseBytes: 20_000 }
    })
    await ms.refresh()
    const doc = ms.snapshot()
    assert.ok(Buffer.byteLength(JSON.stringify(doc)) <= 20_000)
    assert.equal(doc.truncated, true)
  })

  it('takes the crawler from the first peer that has one', async () => {
    const ms = new MeshSummary({
      getBridges: () => [{ url: 'http://A.test:9333' }, { url: 'http://B.test:9333' }],
      fetchPeer: async (u) => {
        if (u.endsWith('/status')) return okRes(statusOf(1))
        if (u.startsWith('http://A') && u.endsWith('/health')) return okRes({ available: false })
        if (u.endsWith('/health')) return okRes({ available: true, verified: 5, totalKnown: 9, buckets: { success: 5 } })
        return okRes({ peers: [{ host: '1.2.3.4', port: 8333, userAgent: '/x/', height: 9, secret: 'no' }] })
      },
      localCrawler: quietCrawler
    })
    await ms.refresh()
    const c = ms.snapshot().crawler
    assert.equal(c.source, 'http://B.test:9333')
    assert.equal(c.peers[0].secret, undefined)
    assert.equal(c.health.verified, 5)
  })
})

describe('/mesh/summary on the status server', () => {
  const seeded = (extra = {}) => {
    const ss = new StatusServer({ config: { pubkeyHex: 'ab', endpoint: 'ws://x:1', name: 'operator-label' }, meshSummary: { fetchPeer: async () => okRes(statusOf(3)), getBridges: () => [{ url: 'http://203.0.113.3:9333' }], localCrawler: quietCrawler, isActive: () => true, ...extra } })
    return ss
  }
  it('anonymous callers get the allowlist view: no URLs, no peer lists, no crawler peers', async () => {
    const ss = seeded()
    await ss._meshSummary.refresh()
    const anon = JSON.stringify(await ss.buildMeshSummary({ anonymous: true }))
    assert.ok(!anon.includes('203.0.113'), 'no bridge address')
    assert.ok(!anon.includes('198.51.100'), 'no peer address')
    assert.ok(!anon.includes('operator-label'))
    const full = await ss.buildMeshSummary({ authenticated: true })
    assert.equal(full.bridges[0].url, 'http://203.0.113.3:9333')
    assert.equal(full.bridges[0].status.peers.list.length, 1)
  })

  it('is served over HTTP, and through the restricted handler only as the anonymous view', async () => {
    const ss = seeded()
    await ss._meshSummary.refresh()
    const srv = http.createServer((req, res) => (req.headers['x-restricted'] ? ss.handleRestricted(req, res) : ss._handleRequest(req, res)))
    await new Promise(r => srv.listen(0, '127.0.0.1', r))
    const get = (headers) => new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port: srv.address().port, path: '/mesh/summary', headers }, (res) => { let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve(JSON.parse(b))) }).on('error', reject))
    try {
      const normal = await get({})
      assert.equal(normal.enabled, true)
      assert.equal(normal.bridges.length, 1)
      const restricted = await get({ 'x-restricted': '1' })
      assert.ok(!JSON.stringify(restricted).includes('203.0.113'))
    } finally { srv.close() }
  })

  it('peers are fetched through the dial policy (Tor), by name, with no local DNS and no direct fetch', async () => {
    const calls = []
    const tor = async (u) => { calls.push(u); return okRes(statusOf(4)) }
    const dialPolicy = { hasTor: true, mode: 'all', providerFetch: tor, torOnlyFetch: tor }
    const realFetch = globalThis.fetch
    globalThis.fetch = async () => { throw new Error('direct fetch must not be used') }
    try {
      const ss = new StatusServer({ config: {}, dialPolicy, meshSummary: { localCrawler: quietCrawler, isActive: () => true, getBridges: () => [{ url: 'http://bridge.example.test:9333' }] } })
      await ss._meshSummary.refresh()
      assert.ok(calls.includes('http://bridge.example.test:9333/status'), 'name-based URL went to the Tor route: ' + calls.join(','))
      assert.equal(ss._meshSummary.snapshot().bridges[0].error, null)
      await assert.rejects(ss._peerFetch('http://10.0.0.5:9333/status'), /private/i)
      await assert.rejects(ss._peerFetch('http://127.0.0.1:9333/status'), /private/i)
    } finally { globalThis.fetch = realFetch }
  })

  it('can be turned off', async () => {
    const ss = new StatusServer({ config: { meshSummary: { enabled: false } } })
    const doc = await ss.buildMeshSummary({})
    assert.equal(doc.enabled, false)
  })
})
