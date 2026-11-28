import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtemp, rm, mkdir, writeFile, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'
import http from 'node:http'
import { PrivateKey, Transaction, P2PKH } from '@bsv/sdk'
import { resolveLeafMode } from '../lib/personal-mode.js'
import { sendTxs, runUpdateEndpoint } from '../lib/actions.js'
import { PersistentStore } from '../lib/persistent-store.js'
import { LocalChainTracker, workForBits } from '../lib/chain-tracker.js'
import { HeaderRelay } from '../lib/header-relay.js'
import { HeaderSource, parseProviderHeader } from '../lib/header-source.js'
import { validateAllTor, resolveAllTor } from '../lib/all-tor.js'
import { validateConfig } from '../lib/config.js'
import { StatusServer } from '../lib/status-server.js'
import { anonymousStatus } from '../lib/anonymous-view.js'
import { runBroadcastWaterfall } from '../lib/broadcast-core.js'
import { EASY_CHECKPOINT, EASY_BITS, mineChain, mine } from './helpers/chain-fixtures.js'

const here = dirname(fileURLToPath(import.meta.url))
const TOR = { socks: '127.0.0.1:9050', dial: 'all' }

describe('allTor / p2p.enabled config', () => {
  it('allTor without tor settings is refused with an explanation', () => {
    assert.throws(() => validateConfig({ allTor: true }), /tor\.socks.*tor\.dial/s)
    assert.throws(() => validateConfig({ allTor: true, tor: { socks: '127.0.0.1:9050' } }), /"all"/)
    assert.throws(() => validateConfig({ allTor: true, tor: { dial: 'all' } }), /tor\.socks/)
    assert.throws(() => validateConfig({ allTor: true, tor: { socks: '127.0.0.1:9050', dial: 'onion' } }), /"all"/)
  })
  it('allTor with tor settings passes the validator and implies both switches off', () => {
    const cfg = { allTor: true, tor: TOR }
    validateConfig(cfg)
    assert.deepEqual(resolveAllTor(cfg), { allTor: true, p2pEnabled: false, teranodeEnabled: false })
  })
  it('allTor conflicts with an explicit p2p.enabled / teranode.enabled true', () => {
    assert.throws(() => validateAllTor({ allTor: true, tor: TOR, p2p: { enabled: true } }), /p2p\.enabled/)
    assert.throws(() => validateAllTor({ allTor: true, tor: TOR, teranode: { enabled: true } }), /teranode\.enabled/)
  })
  it('types are checked; defaults keep today\'s behaviour', () => {
    assert.throws(() => validateConfig({ allTor: 'yes' }), TypeError)
    assert.throws(() => validateConfig({ p2p: { enabled: 'no' } }), TypeError)
    assert.deepEqual(resolveAllTor({}), { allTor: false, p2pEnabled: true, teranodeEnabled: true })
    assert.deepEqual(resolveAllTor({ p2p: { enabled: false } }), { allTor: false, p2pEnabled: false, teranodeEnabled: true })
  })
})

// ── header source ──────────────────────────────────────────

class FakePeers extends EventEmitter {
  constructor () { super(); this.peers = new Map(); this.sent = [] }
  add (pk, authenticated = true) { this.peers.set(pk, { connected: true, authenticated, send: (m) => this.sent.push([pk, m]) }) }
  broadcast () { return 0 }
}

let dir, store, tracker, peers, relay, src, logs
const CP = EASY_CHECKPOINT

async function setup (opts = {}) {
  dir = await mkdtemp(join(tmpdir(), 'alltor-'))
  store = new PersistentStore(dir)
  await store.open()
  tracker = new LocalChainTracker({ store, checkpoint: CP })
  peers = new FakePeers()
  relay = new HeaderRelay(peers)
  logs = []
  src = new HeaderSource({ peerManager: peers, headerRelay: relay, chainTracker: tracker, store, log: (m) => logs.push(m), pollMs: 3600e3, ...opts })
  relay.setGate({ onAnnounce: (pk, m) => src.onMeshAnnounce(pk, m), onHeaders: (pk, m) => src.onMeshHeaders(pk, m) })
  await tracker.load()
}

const wocShape = (h) => ({ hash: h.hash, height: h.height, version: h.version, merkleroot: h.merkleRoot, time: h.timestamp, nonce: h.nonce, bits: h.bits.toString(16), previousblockhash: h.prevHash })

describe('HeaderSource (BSV P2P off)', () => {
  beforeEach(() => setup())
  afterEach(async () => { src.stop(); await store.close(); await rm(dir, { recursive: true, force: true }) })

  it('headers from three authenticated mesh peers advance the validated tip; two do not', async () => {
    const chain = mineChain(CP, 5)
    peers.add('A'); peers.add('B'); peers.add('C')
    relay._handleMessage('A', { type: 'headers', headers: chain })
    relay._handleMessage('B', { type: 'headers', headers: chain })
    await src.flush()
    assert.equal(tracker.tip, null, 'two mesh voices are not enough without the provider')
    assert.equal(src.status().pending, 5)
    assert.equal(src.status().stale, true)
    relay._handleMessage('C', { type: 'headers', headers: chain })
    await src.flush()
    assert.equal(tracker.tip.height, CP.height + 5)
    assert.equal(relay.bestHeight, CP.height + 5, 'relay carries only validated headers')
    assert.equal(src.status().height, CP.height + 5)
    assert.equal(src.status().ageSeconds, 0)
  })

  it('a header with bad proof of work is rejected, even from every peer', async () => {
    const chain = mineChain(CP, 2)
    const bad = { ...chain[0], nonce: chain[0].nonce + 1 } // hash no longer matches
    const hard = { ...mine(CP.height + 1, CP.hash), bits: 0x1d00ffff } // stated bits far harder than the hash
    peers.add('A'); peers.add('B'); peers.add('C')
    for (const pk of ['A', 'B', 'C']) relay._handleMessage(pk, { type: 'headers', headers: [bad, hard] })
    await src.flush()
    assert.equal(tracker.tip, null)
    assert.equal(src.status().rejected.badProofOfWork, 6)
    assert.ok(logs.some(l => /REJECTED header without valid proof of work/.test(l)))
  })

  it('an unlinked header (gap or wrong parent) is never accepted', async () => {
    const chain = mineChain(CP, 4)
    peers.add('A'); peers.add('B'); peers.add('C')
    const V = ['A', 'B', 'C']
    for (const pk of V) relay._handleMessage(pk, { type: 'headers', headers: [chain[2], chain[3]] }) // parent missing
    await src.flush()
    assert.equal(tracker.tip, null)
    const wrongParent = mine(CP.height + 1, 'cd'.repeat(32))
    for (const pk of V) relay._handleMessage(pk, { type: 'headers', headers: [wrongParent] })
    await src.flush()
    assert.equal(tracker.tip, null)
    // the missing parents arrive: now the chain connects
    for (const pk of V) relay._handleMessage(pk, { type: 'headers', headers: [chain[0], chain[1]] })
    await src.flush()
    assert.equal(tracker.tip.height, CP.height + 4)
  })

  it('an announce from a peer that claims to be ahead asks for headers above the validated tip; the claim is never our height', async () => {
    peers.add('A')
    relay._handleMessage('A', { type: 'header_announce', height: 9_999_999, hash: 'ff'.repeat(32) })
    assert.deepEqual(peers.sent.at(-1), ['A', { type: 'header_request', fromHeight: CP.height + 1 }])
    assert.equal(tracker.tip, null)
    assert.equal(relay.bestHeight, -1)
  })

  it('provider fallback: one authenticated mesh peer plus the provider (fetched through the given route) agree', async () => {
    src.stop()
    const chain = mineChain(CP, 3)
    const urls = []
    const providerFetch = async (url) => {
      urls.push(url)
      const j = (o) => ({ ok: true, status: 200, json: async () => o })
      if (url.endsWith('/chain/info')) return j({ blocks: CP.height + 3 })
      const m = /\/block\/height\/(\d+)$/.exec(url)
      return j(wocShape(chain[Number(m[1]) - CP.height - 1]))
    }
    src = new HeaderSource({ peerManager: peers, headerRelay: relay, chainTracker: tracker, store, log: (m) => logs.push(m), providerFetch, providerBase: 'https://woc.example/v1/bsv/main', pollMs: 3600e3 })
    relay.setGate({ onAnnounce: (pk, m) => src.onMeshAnnounce(pk, m), onHeaders: (pk, m) => src.onMeshHeaders(pk, m) })
    await src.pollProvider()
    assert.equal(tracker.tip, null, 'the provider alone is one voice')
    assert.ok(urls.every(u => u.startsWith('https://woc.example/')))
    peers.add('A')
    relay._handleMessage('A', { type: 'headers', headers: chain })
    await src.flush()
    assert.equal(tracker.tip.height, CP.height + 3)
  })

  it('the provider cannot push a header without proof of work', async () => {
    src.stop()
    const chain = mineChain(CP, 1)
    const forged = { ...wocShape(chain[0]), nonce: chain[0].nonce + 7 }
    const providerFetch = async (url) => ({ ok: true, status: 200, json: async () => (url.endsWith('/chain/info') ? { blocks: CP.height + 1 } : forged) })
    src = new HeaderSource({ peerManager: peers, headerRelay: relay, chainTracker: tracker, store, log: (m) => logs.push(m), providerFetch, providerBase: 'https://woc.example/v1/bsv/main' })
    await src.pollProvider()
    assert.equal(tracker.tip, null)
    assert.equal(src.status().rejected.badProofOfWork, 1)
  })

  it('with no source answering, status says stale and the log says so', async () => {
    src._checkStale()
    assert.ok(logs.some(l => /STALE/.test(l)))
    const s = src.status()
    assert.equal(s.stale, true)
    assert.equal(s.ageSeconds, null)
    assert.equal(s.height, null)
  })

  it('parseProviderHeader reads the hex bits string', () => {
    const h = mine(CP.height + 1, CP.hash)
    assert.deepEqual(parseProviderHeader(wocShape(h)), { height: h.height, hash: h.hash, prevHash: h.prevHash, merkleRoot: h.merkleRoot, timestamp: h.timestamp, bits: EASY_BITS, nonce: h.nonce, version: h.version })
  })
})

// ── no bsvNode anywhere ─────────────────────────────────────

describe('no BSV P2P client: broadcast, payment and status paths', () => {
  it('broadcast waterfall goes ARC/WoC only, no P2P step, no crash', async () => {
    const calls = []
    const txRelay = { broadcastTx: () => 0, confirmTx () {} }
    const orig = globalThis.fetch
    globalThis.fetch = async (u) => { calls.push(String(u)); return { ok: true, status: 200, json: async () => ({ txStatus: 'SEEN_ON_NETWORK' }), text: async () => '' } }
    try {
      const r = await runBroadcastWaterfall({ txRelay, bsvNodeClient: null }, { txid: 'aa'.repeat(32), rawHex: '00' })
      assert.notEqual(r.source, 'p2p')
      assert.ok(calls.length >= 1)
    } finally { globalThis.fetch = orig }
  })

  it('status: bsvNode enabled false, teranode off, header source and age; anonymous view adds nothing revealing', async () => {
    const k = PrivateKey.fromRandom()
    const config = { wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), endpoint: 'ws://x.onion:8333', name: 'operator-label', meshId: '70016' }
    const headerSource = { status: () => ({ source: 'mesh+provider', minAgree: 3, height: 5, hash: 'ab', ageSeconds: 12, tipTimeAgeSeconds: 100, stale: false, pending: 3, rejected: { badProofOfWork: 1 }, provider: { ok: true, errors: 0 }, peerIds: ['SECRETPEER'] }) }
    const ss = new StatusServer({ config, bsvNodeClient: null, p2pEnabled: false, allTor: true, headerSource })
    const full = await ss.getStatus()
    assert.equal(full.bsvNode.enabled, false)
    assert.equal(full.bsvNode.connected, false)
    assert.equal(full.bsvNode.peers, 0)
    assert.equal(full.teranode.enabled, false)
    assert.equal(full.headerSource.source, 'mesh+provider')
    assert.equal(full.headerSource.ageSeconds, 12)
    assert.equal(full.allTor, true)
    const anon = anonymousStatus(full)
    assert.deepEqual(anon.headerSource, { source: 'mesh+provider', stale: false, ageSeconds: 12 })
    assert.equal(anon.bsvNode.enabled, false)
    assert.ok(!JSON.stringify(anon).includes('SECRETPEER'))
    assert.ok(!('allTor' in anon))
    // health and the chain section do not crash either
    assert.equal((await ss.buildHealth()).connectedPeers, 0)
  })
})

// ── boot: no socket other than the SOCKS port or loopback ───

describe('boot with allTor (child process)', () => {
  it('starts offline, reports headers stale, and opens no socket except to the SOCKS port or loopback', async () => {
    const home = await mkdtemp(join(tmpdir(), 'alltor-home-'))
    await mkdir(join(home, '.relay-bridge'), { recursive: true })
    const k = PrivateKey.fromRandom()
    const cfg = { name: 'alltor-test', wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), address: k.toPublicKey().toAddress(), endpoint: 'ws://your-bridge-ip:8333', meshId: '70016', port: 19335, statusPort: 19334, statusSecret: 'a'.repeat(64), dataDir: join(home, '.relay-bridge', 'data'), seedPeers: [], leafMode: true, allTor: true, tor: { socks: '127.0.0.1:19051', dial: 'all' } }
    await writeFile(join(home, '.relay-bridge', 'config.json'), JSON.stringify(cfg))
    const netLog = join(home, 'net.log')
    await writeFile(netLog, '')
    const child = spawn(process.execPath, ['--import', join(here, 'helpers', 'net-record.mjs'), '--import', join(here, '..', 'crypto-polyfill.js'), join(here, '..', 'cli.js'), 'start'], { env: { ...process.env, HOME: home, NET_LOG: netLog }, stdio: ['ignore', 'pipe', 'pipe'] })
    let out = ''
    child.stdout.on('data', d => { out += d })
    child.stderr.on('data', d => { out += d })
    const t0 = Date.now()
    while (!(/\[headers\] STALE/.test(out) && /provider poll failed/.test(out)) && Date.now() - t0 < 20000) await new Promise(r => setTimeout(r, 200))
    child.kill('SIGTERM')
    await new Promise(r => child.once('exit', r))
    try {
      assert.match(out, /\[ALL-TOR\] no direct connections: BSV P2P off, Teranode off; headers from mesh\+provider/)
      assert.match(out, /\[headers\] STALE/)
      assert.match(out, /provider poll failed: .*19051/)
      assert.ok(!/BSV P2P: connected|Teranode P2P: connecting/.test(out))
      const lines = (await readFile(netLog, 'utf8')).split('\n').filter(Boolean).map(l => JSON.parse(l))
      const loop = (h) => /^(127\.|localhost$|::1$|0\.0\.0\.0$|::$)/.test(String(h))
      const bad = lines.filter(l => (l.kind === 'connect' && !loop(l.host)) || l.kind === 'udp' || (l.kind === 'dns' && !loop(l.host)))
      assert.deepEqual(bad, [], 'only loopback / the SOCKS port: ' + JSON.stringify(bad))
      assert.ok(lines.some(l => l.kind === 'connect' && Number(l.port) === 19051), JSON.stringify(lines) + out.slice(-600), 'the provider route went to the SOCKS port')
    } finally { await rm(home, { recursive: true, force: true }) }
  })
})
