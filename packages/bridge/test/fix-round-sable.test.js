import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { MeshSummary, cleanCrawlerHealth, cleanCrawlerPeer } from '../lib/mesh-summary.js'
import { StatusServer, isBlockedIp } from '../lib/status-server.js'
import { createDialPolicy, isLocalHost } from '../lib/dial-policy.js'
import { createPaymentGate } from '../lib/x402-middleware.js'

const sleep = (ms) => new Promise(r => setTimeout(r, ms))
const okRes = (body) => ({ ok: true, status: 200, headers: { get: () => 'application/json' }, text: async () => JSON.stringify(body), json: async () => body })
const statusOf = (n) => ({ bridge: { name: 'b' + n, pubkeyHex: 'pk' + n, version: '5.3.0' }, peers: { connected: 1, list: [] }, headers: { bestHeight: n }, txs: { mempool: n } })
const quiet = async () => null

describe('M3: host names are not IPv6 prefixes (tor.dial "all")', () => {
  it('isLocalHost treats fdroid.org, fe80example.com and fc00.example as public names, IPv6 literals as local', () => {
    for (const h of ['fdroid.org', 'fe80example.com', 'fc00.example', 'fd1.attacker.example']) assert.equal(isLocalHost(h), false, h)
    for (const h of ['fd00::1', '[fe80::1]', 'fc00::5', '::1', 'localhost', '10.1.2.3']) assert.equal(isLocalHost(h), true, h)
  })
  it('under tor.dial "all" those names go through Tor, never a direct fetch', async () => {
    const tor = []
    const transport = { torFetch: async (u) => { tor.push(u); return okRes({}) }, checkReachable: async () => true }
    const dp = createDialPolicy({ socks: '127.0.0.1:9050', dial: 'all' }, { transport })
    const realFetch = globalThis.fetch
    const direct = []
    globalThis.fetch = async (u) => { direct.push(u); return okRes({}) }
    try {
      for (const h of ['fdroid.org', 'fe80example.com', 'fc00.example']) await dp.providerFetch('http://' + h + ':9333/status', {})
    } finally { globalThis.fetch = realFetch }
    assert.equal(tor.length, 3)
    assert.deepEqual(direct, [])
  })
  it('_peerFetch fails closed: "via Tor" never falls back to a direct fetch', async () => {
    const direct = []
    const dp = { hasTor: true, mode: 'all', providerFetch: async (u) => { direct.push(u); return okRes({}) } } // no torOnlyFetch
    const ss = new StatusServer({ config: {}, dialPolicy: dp, meshSummary: { localCrawler: quiet } })
    await assert.rejects(ss._peerFetch('http://fdroid.org:9333/status'), /Tor/)
    assert.deepEqual(direct, [])
    const viaTor = []
    const dp2 = { hasTor: true, mode: 'all', providerFetch: async (u) => { direct.push(u); return okRes({}) }, torOnlyFetch: async (u) => { viaTor.push(u); return okRes({ ok: 1 }) } }
    const ss2 = new StatusServer({ config: {}, dialPolicy: dp2, meshSummary: { localCrawler: quiet } })
    await ss2._peerFetch('http://fe80example.com:9333/status')
    assert.equal(viaTor.length, 1)
    assert.deepEqual(direct, [])
  })
})

describe('M4b: crawler bucket names and persisted crawler data', () => {
  it('only the crawler\'s own bucket names survive', () => {
    const h = cleanCrawlerHealth({ available: true, buckets: { success: 2, error: 1, '<svg onload=alert(1)>': 5, constructor: 1 } })
    assert.deepEqual(Object.keys(h.buckets).sort(), ['error', 'success'])
  })
  it('load() cleans a file written by an older build', async () => {
    const { mkdtempSync, writeFileSync } = await import('node:fs')
    const { join } = await import('node:path')
    const dir = mkdtempSync(join(process.env.TMPDIR || '/tmp', 'ms-load-'))
    const file = join(dir, 'mesh-summary.json')
    writeFileSync(file, JSON.stringify({ version: 1, savedAt: 1, entries: [], crawler: { source: 'http://a', fetchedAt: Date.now(), health: { available: true, buckets: { '<svg onload=1>': 3, success: 1 }, evil: '<x>' }, peers: [{ host: '<img src=x>', port: 8333, userAgent: 'u', height: 1, secret: 's' }, 5, null] } }))
    const ms = new MeshSummary({ getBridges: () => [], fetchPeer: async () => null, localCrawler: quiet, filePath: file })
    const c = ms.snapshot().crawler
    assert.deepEqual(Object.keys(c.health.buckets), ['success'])
    assert.equal(c.health.evil, undefined)
    assert.equal(c.peers.length, 1)
    assert.equal(c.peers[0].secret, undefined)
  })
})

describe('S5: more non-public ranges are blocked', () => {
  it('198.18.0.0/15 and 192.0.0.0/24', () => {
    for (const ip of ['198.18.0.1', '198.19.255.254', '192.0.0.8']) assert.equal(isBlockedIp(ip), true, ip)
    for (const ip of ['198.20.0.1', '192.0.1.1', '93.184.216.34']) assert.equal(isBlockedIp(ip), false, ip)
  })
})

describe('M2: the refresher is bounded', () => {
  it('_proxyFetch reads the body under a streaming cap and cancels the stream', async () => {
    let pulled = 0; let cancelled = false
    const body = new ReadableStream({ pull (c) { pulled++; c.enqueue(new Uint8Array(1024)); if (pulled > 5000) c.close() }, cancel () { cancelled = true } })
    const dp = { providerFetch: async () => new Response(body, { status: 200 }) }
    const ss = new StatusServer({ config: {}, dialPolicy: dp, meshSummary: { localCrawler: quiet } })
    const r = await ss._peerFetch('http://93.184.216.34:9333/status', { maxBytes: 10 * 1024 })
    assert.equal(r.tooLarge, true)
    assert.ok(cancelled, 'stream cancelled')
    assert.ok(pulled < 100, 'stopped reading early: ' + pulled)
    await assert.rejects(r.json())
  })
  it('caps the number of entries, and a dropped directory entry is pruned after 10 minutes', async () => {
    let t = 1_000_000; let list = Array.from({ length: 500 }, (_, i) => ({ url: 'http://h' + i + '.test:9333' }))
    const ms = new MeshSummary({ getBridges: () => list, fetchPeer: async () => okRes(statusOf(1)), localCrawler: quiet, now: () => t })
    await ms.refresh()
    assert.ok(ms.snapshot().bridges.length <= 200)
    list = list.slice(0, 2); t += 11 * 60 * 1000
    ms._cache = null
    await ms.refresh()
    assert.equal(ms.snapshot().bridges.length, 2)
  })
  it('crawler health and peers are typed and capped', () => {
    const h = cleanCrawlerHealth({ available: true, verified: 5, totalKnown: '9', buckets: { success: 5, ['x'.repeat(100)]: 1, bad: 'no' }, evil: '<script>' })
    assert.deepEqual(Object.keys(h).sort(), ['available', 'buckets', 'totalKnown', 'verified'])
    assert.equal(h.totalKnown, 0)
    assert.ok(Object.keys(h.buckets).every(k => k.length <= 32))
    const p = cleanCrawlerPeer({ host: 'h'.repeat(1000), port: '8333', userAgent: 'u'.repeat(1000), height: 'x', extra: 1 })
    assert.equal(p.host.length, 255); assert.equal(p.userAgent.length, 100); assert.equal(p.port, null); assert.equal(p.height, null); assert.equal(p.extra, undefined)
    assert.equal(cleanCrawlerPeer({ host: 5 }), null)
  })
  it('size capping is linear and the snapshot is cached for a few seconds', async () => {
    const big = { ...statusOf(1), peers: { connected: 1, list: Array.from({ length: 300 }, (_, i) => ({ endpoint: 'ws://198.51.100.' + (i % 250) + ':8333', connected: true })) } }
    const ms = new MeshSummary({ getBridges: () => Array.from({ length: 200 }, (_, i) => ({ url: 'http://h' + i + '.test:9333' })), fetchPeer: async () => okRes(big), localCrawler: quiet, options: { maxResponseBytes: 200_000 } })
    await ms.refresh()
    const t0 = Date.now()
    const d1 = ms.snapshot()
    assert.ok(Date.now() - t0 < 1500, 'capped in ' + (Date.now() - t0) + ' ms')
    assert.ok(Buffer.byteLength(JSON.stringify(d1)) <= 200_000)
    assert.equal(ms.snapshot().bridges, d1.bridges, 'cached snapshot reused')
  })
  it('validates interval, concurrency and timeout', () => {
    const ms = new MeshSummary({ getBridges: () => [], fetchPeer: async () => null, localCrawler: quiet, options: { intervalMs: 0, concurrency: 100, timeoutMs: 1 } })
    assert.ok(ms._o.intervalMs >= 10_000)
    assert.equal(ms._o.concurrency, 8)
    assert.ok(ms._o.timeoutMs >= 2000)
    const ms2 = new MeshSummary({ getBridges: () => [], fetchPeer: async () => null, localCrawler: quiet, options: { concurrency: 0 } })
    assert.equal(ms2._o.concurrency, 1)
  })
  it('a tick queued by start() does not run after stop()', async () => {
    let fetches = 0
    const ms = new MeshSummary({ getBridges: () => [{ url: 'http://a.test:9333' }], fetchPeer: async () => { fetches++; return okRes(statusOf(1)) }, localCrawler: quiet })
    ms.start(); await ms.stop()
    await sleep(40)
    assert.equal(fetches, 0)
    await ms.refresh()
    assert.equal(fetches, 0, 'a stopped refresher stays stopped')
  })
})

describe('S2: idle unless Tor carries it or the dashboard asked', () => {
  const get = (port, path) => new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port, path }, (res) => { let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve({ status: res.statusCode, body: b })) }).on('error', reject))
  it('does not contact peers until /mesh/summary is requested; /mesh/summary is rate limited', async () => {
    let fetches = 0
    const ss = new StatusServer({ config: {}, meshSummary: { localCrawler: quiet, getBridges: () => [{ url: 'http://93.184.216.34:9333' }], fetchPeer: async (u) => { if (u.endsWith('/status')) fetches++; return okRes(statusOf(1)) } } })
    await ss._meshSummary.refresh()
    assert.equal(fetches, 0, 'idle')
    const srv = http.createServer((req, res) => ss._handleRequest(req, res))
    await new Promise(r => srv.listen(0, '127.0.0.1', r))
    try {
      const r1 = await get(srv.address().port, '/mesh/summary')
      assert.equal(r1.status, 200)
      await sleep(50)
      assert.equal(fetches, 1, 'the request woke the refresher')
      let last = 200
      for (let i = 0; i < 125; i++) last = (await get(srv.address().port, '/mesh/summary')).status
      assert.equal(last, 429)
    } finally { srv.close() }
  })
  it('runs without a request when Tor carries every call', async () => {
    let fetches = 0
    const tor = async (u) => { if (String(u).endsWith('/status')) fetches++; return okRes(statusOf(1)) }
    const ss = new StatusServer({ config: {}, dialPolicy: { hasTor: true, mode: 'all', providerFetch: tor, torOnlyFetch: tor }, meshSummary: { localCrawler: quiet, getBridges: () => [{ url: 'http://b.example.test:9333' }] } })
    await ss._meshSummary.refresh()
    assert.equal(fetches, 1)
  })
})

describe('S6: x402.fulfillmentAware is ignored with a warning', () => {
  it('warns', () => {
    const warns = []; const w = console.warn; console.warn = (...a) => warns.push(a.join(' '))
    try { createPaymentGate({ x402: { enabled: true, payTo: '1KhH4VshyN8PnzxbTSjiojcQbbABNSZyzR', fulfillmentAware: ['GET /x'] } }, {}, async () => ({})) } finally { console.warn = w }
    assert.ok(warns.some(m => /fulfillmentAware.*IGNORED/.test(m)))
  })
})
