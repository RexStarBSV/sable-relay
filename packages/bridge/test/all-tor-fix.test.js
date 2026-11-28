import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import http from 'node:http'
import { mkdtemp, rm, mkdir, writeFile, readFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'
import { PrivateKey, Transaction, P2PKH } from '@bsv/sdk'
import { PersistentStore } from '../lib/persistent-store.js'
import { LocalChainTracker, headerHash, bitsToTarget } from '../lib/chain-tracker.js'
import { HeaderRelay } from '../lib/header-relay.js'
import { HeaderSource } from '../lib/header-source.js'
import { validateConfig } from '../lib/config.js'
import { StatusServer } from '../lib/status-server.js'
import { resolveLeafMode } from '../lib/personal-mode.js'
import { sendTxs } from '../lib/actions.js'
import { EASY_CHECKPOINT, mineChain, mine } from './helpers/chain-fixtures.js'

const here = dirname(fileURLToPath(import.meta.url))
const CP = EASY_CHECKPOINT

class FakePeers extends EventEmitter {
  constructor () { super(); this.peers = new Map(); this.sent = [] }
  add (pk, authenticated = true) { this.peers.set(pk, { connected: true, authenticated, send: (m) => this.sent.push([pk, m]) }) }
  broadcast () { return 0 }
}

let dir, store, tracker, peers, relay, src, logs
async function setup (cp = CP, opts = {}) {
  dir = await mkdtemp(join(tmpdir(), 'alltor-fix-'))
  store = new PersistentStore(dir)
  await store.open()
  tracker = new LocalChainTracker({ store, checkpoint: cp })
  peers = new FakePeers()
  relay = new HeaderRelay(peers)
  logs = []
  src = new HeaderSource({ peerManager: peers, headerRelay: relay, chainTracker: tracker, store, log: (m) => logs.push(m), pollMs: 3600e3, ...opts })
  relay.setGate({ onAnnounce: (pk, m) => src.onMeshAnnounce(pk, m), onHeaders: (pk, m) => src.onMeshHeaders(pk, m) })
  await tracker.load()
}
async function teardown () { src.stop(); await store.close(); await rm(dir, { recursive: true, force: true }) }
const all3 = (headers) => { for (const pk of ['A', 'B', 'C']) relay._handleMessage(pk, { type: 'headers', headers }) }

// ── M3: reorgs, total work, difficulty step ─────────────────

describe('M3 header source follows reorgs and picks branches by total work', () => {
  beforeEach(() => setup())
  afterEach(teardown)

  it('a one-block orphan at the tip is replaced when the honest chain builds on its sibling (the review repro)', async () => {
    peers.add('A'); peers.add('B'); peers.add('C')
    const base = mineChain(CP, 3)
    const orphan = mine(CP.height + 4, base[2].hash, { root: 'aa'.repeat(32) })
    all3([...base, orphan])
    await src.flush()
    assert.equal(tracker.tip.hash, orphan.hash)
    const win = mine(CP.height + 4, base[2].hash, { root: 'bb'.repeat(32) })
    const next = mine(CP.height + 5, win.hash)
    const next2 = mine(CP.height + 6, next.hash)
    peers.sent.length = 0
    all3([next, next2]) // peers answer a request from tip+1: the successors only
    await src.flush()
    assert.equal(tracker.tip.hash, orphan.hash, 'the successors alone cannot link yet')
    const asked = peers.sent.filter(([, m]) => m.type === 'header_request').map(([, m]) => m.fromHeight)
    assert.ok(asked.length > 0 && asked.every(h => h < tracker.tip.height + 1), 'asked again from below the tip: ' + asked)
    assert.ok(logs.some(l => /do not link to it/.test(l)))
    all3([win]) // the answer to the wider request
    await src.flush()
    assert.equal(tracker.tip.hash, next2.hash, 'the heavier branch is now the tip')
    assert.equal(tracker.tip.height, CP.height + 6)
    assert.equal((await tracker.headerAt(CP.height + 4)).hash, win.hash)
    assert.equal(src.rewind, 0, 'rewind resets after the tip moves cleanly')
  })

  it('the provider also compares below the tip when agreed headers do not link', async () => {
    src.stop()
    const base = mineChain(CP, 3)
    const orphan = mine(CP.height + 4, base[2].hash, { root: 'aa'.repeat(32) })
    const win = mine(CP.height + 4, base[2].hash, { root: 'bb'.repeat(32) })
    const next = mine(CP.height + 5, win.hash)
    const asked = []
    const j = (o) => ({ ok: true, status: 200, json: async () => o })
    const woc = (h) => ({ hash: h.hash, height: h.height, version: h.version, merkleroot: h.merkleRoot, time: h.timestamp, nonce: h.nonce, bits: h.bits.toString(16), previousblockhash: h.prevHash })
    let view = new Map([...base, orphan].map(h => [h.height, h]))
    const providerFetch = async (url) => {
      if (url.endsWith('/chain/info')) return j({ blocks: Math.max(...view.keys()) })
      const n = Number(/(\d+)$/.exec(url)[1]); asked.push(n); return j(woc(view.get(n)))
    }
    peers.add('A')
    src = new HeaderSource({ peerManager: peers, headerRelay: relay, chainTracker: tracker, store, log: (m) => logs.push(m), providerFetch, providerBase: 'https://woc.example/v1', pollMs: 3600e3 })
    relay.setGate({ onAnnounce: (pk, m) => src.onMeshAnnounce(pk, m), onHeaders: (pk, m) => src.onMeshHeaders(pk, m) })
    relay._handleMessage('A', { type: 'headers', headers: [...base, orphan] })
    await src.pollProvider()
    assert.equal(tracker.tip.hash, orphan.hash)
    // the network moves on: the provider now serves the other branch
    view = new Map([...base, win, next].map(h => [h.height, h]))
    asked.length = 0
    relay._handleMessage('A', { type: 'headers', headers: [next] })
    await src.pollProvider() // gets next (agrees with A), which does not link: the source widens and the provider looks below the tip
    for (let i = 0; i < 20 && !asked.some(h => h <= CP.height + 4); i++) await new Promise(r => setImmediate(r))
    assert.ok(asked.some(h => h <= CP.height + 4), 'provider asked at or below the competing height: ' + asked)
    relay._handleMessage('A', { type: 'headers', headers: [win] }) // the mesh voice's answer to the wider request
    await src.pollProvider()
    await src.flush()
    assert.equal(tracker.tip.hash, next.hash)
    assert.equal(tracker.tip.height, CP.height + 5)
  })

  it('a cheaper (lower total work) branch with MORE headers never becomes the tip, even from three voices', async () => {
    await teardown()
    const BASE = 0x1f3fffff
    const EASYSTEP = 0x1f7ffffe // about 2x easier: the largest allowed step
    const cp = { height: 2000, hash: 'dd'.repeat(32), bits: BASE }
    await setup(cp)
    peers.add('A'); peers.add('B'); peers.add('C')
    const main = mineChain(cp, 3, { bits: BASE })
    all3(main)
    await src.flush()
    assert.equal(tracker.tip.hash, main[2].hash)
    const x = []; let prev = cp.hash
    for (let i = 1; i <= 4; i++) { const h = mine(cp.height + i, prev, { bits: EASYSTEP, root: 'cc'.repeat(32) }); x.push(h); prev = h.hash }
    all3(x)
    await src.flush()
    await src.flush()
    assert.equal(tracker.tip.hash, main[2].hash, 'four easy headers (about 2 units of work) lose to three full ones')
    assert.ok(!logs.some(l => /reorg to a heavier/.test(l)))
  })

  it('a header four times easier than its parent is refused at the tip, even when three voices send it', async () => {
    await teardown()
    const BASE = 0x1f3fffff
    const cp = { height: 3000, hash: 'ee'.repeat(32), bits: BASE }
    await setup(cp)
    peers.add('A'); peers.add('B'); peers.add('C')
    const main = mineChain(cp, 2, { bits: BASE })
    all3(main)
    await src.flush()
    const cheaper = mine(cp.height + 3, main[1].hash, { bits: 0x2000ffff }) // about 4x easier than its parent
    all3([cheaper])
    await src.flush()
    assert.equal(tracker.tip.height, cp.height + 2, 'a 4x-easier header is not the tip')
  })

  it('HeaderRelay (peer side) follows the heavier branch instead of keeping the first header per height', () => {
    const base = mineChain(CP, 3)
    const a = mine(CP.height + 4, base[2].hash, { root: 'aa'.repeat(32) })
    const b = mine(CP.height + 4, base[2].hash, { root: 'bb'.repeat(32) })
    const c = mine(CP.height + 5, b.hash)
    const r = new HeaderRelay(new FakePeers())
    r.addHeaders([...base, a])
    assert.equal(r.bestHash, a.hash)
    assert.equal(r.addHeader(b), false, 'equal work keeps the first')
    assert.equal(r.addHeader(c), true, 'its heavier branch is adopted')
    assert.equal(r.bestHash, c.hash)
    assert.equal(r.getHeader(CP.height + 4).hash, b.hash)
  })

  it('HeaderRelay never adopts a lighter branch', () => {
    const BASE = 0x1f3fffff
    const cp = { height: 10, hash: 'ab'.repeat(32), bits: BASE }
    const main = mineChain(cp, 3, { bits: BASE })
    const x = []; let prev = cp.hash
    for (let i = 1; i <= 4; i++) { const h = mine(cp.height + i, prev, { bits: 0x1f7ffffe, root: 'cc'.repeat(32) }); x.push(h); prev = h.hash }
    const r = new HeaderRelay(new FakePeers())
    r.addHeaders(main)
    for (const h of x) r.addHeader(h)
    assert.equal(r.bestHash, main[2].hash)
  })
})

// ── S1, S2, S3 ───────────────────────────────────────────────

describe('S1/S2/S3 voices, agreement and staging limits', () => {
  beforeEach(() => setup())
  afterEach(teardown)

  it('S1: a connection that has not completed the crypto handshake is not a voice', async () => {
    peers.add('A', false); peers.add('B', false); peers.add('C', false)
    all3(mineChain(CP, 3))
    await src.flush()
    assert.equal(src.stage.size, 0, 'nothing staged')
    assert.equal(tracker.tip, null)
    relay._handleMessage('A', { type: 'header_announce', height: 99999, hash: 'ff'.repeat(32) })
    assert.equal(peers.sent.length, 0, 'no request to an unauthenticated peer')
  })

  it('S1: allTor forces refuseLegacyHello; providerBase must be https', () => {
    assert.equal(resolveLeafMode({ allTor: true, leafMode: true, tor: { socks: '127.0.0.1:9050', dial: 'all' }, refuseLegacyHello: false }).refuseLegacyHello, true)
    assert.equal(resolveLeafMode({ leafMode: true }).refuseLegacyHello, false)
    assert.throws(() => validateConfig({ headers: { providerBase: 'http://woc.example/v1' } }), /https/)
    validateConfig({ headers: { providerBase: 'https://woc.example/v1', minAgree: 3, minAgreeWithProvider: 1 } })
  })

  it('S2: two mesh voices alone, or the provider alone, are not enough; the provider plus one authenticated mesh voice is; three mesh voices are', async () => {
    const chain = mineChain(CP, 2)
    peers.add('A'); peers.add('B')
    relay._handleMessage('A', { type: 'headers', headers: chain })
    relay._handleMessage('B', { type: 'headers', headers: chain })
    await src.flush()
    assert.equal(tracker.tip, null)
    src._stage('provider', chain)
    await src.flush()
    assert.equal(tracker.tip.height, CP.height + 2, 'provider plus authenticated mesh voices')
    assert.equal(src.status().minAgree, 3)
    assert.equal(src.status().minAgreeWithProvider, 1)
  })

  it('S2: the provider alone is one voice', async () => {
    src._stage('provider', mineChain(CP, 2))
    await src.flush()
    assert.equal(tracker.tip, null)
  })

  it('S3: heights at or below the reorg window, far above the tip, and over-easy targets are not staged', async () => {
    peers.add('A'); peers.add('B'); peers.add('C')
    all3(mineChain(CP, 3))
    await src.flush()
    const before = src.stage.size
    const farAbove = mine(CP.height + 5000, 'cc'.repeat(32))
    const atCheckpoint = mine(CP.height, 'cc'.repeat(32))
    relay._handleMessage('A', { type: 'headers', headers: [farAbove, atCheckpoint] })
    assert.equal(src.stage.size, before)
    // a header whose target is far above 16x the tip's: tip bits are 0x207fffff (max), nothing is easier, so use a hard tip
  })

  it('S3: a header claiming a target more than 16 times the tip target is not staged', async () => {
    await teardown()
    const BASE = 0x1e03ffff
    const cp = { height: 500, hash: 'ab'.repeat(32), bits: BASE }
    await setup(cp)
    peers.add('A')
    const easy = mine(cp.height + 1, cp.hash, { bits: 0x1f7fffff })
    relay._handleMessage('A', { type: 'headers', headers: [easy] })
    assert.equal(src.stage.size, 0)
    assert.equal(src.status().rejected.badProofOfWork, 1)
  })

  it('S3: one source cannot evict another source\'s staged entries beyond its own cap', async () => {
    await teardown()
    await setup(CP, { perSourceCap: 5 })
    peers.add('A'); peers.add('B')
    const honest = mineChain(CP, 2)
    relay._handleMessage('B', { type: 'headers', headers: honest })
    const junk = []
    for (let i = 0; i < 20; i++) junk.push(mine(CP.height + 1, 'cd'.repeat(32), { root: i.toString(16).padStart(64, '0') }))
    relay._handleMessage('A', { type: 'headers', headers: junk })
    assert.equal([...src.stage.values()].filter(e => e.sources.has('A')).length, 5)
    assert.equal([...src.stage.values()].filter(e => e.sources.has('B')).length, 2, 'B\'s entries survive')
  })

  it('S4: with no BSV P2P client the chain routes count the header source\'s voices while fresh, 0 while stale', async () => {
    const k = PrivateKey.fromRandom()
    const config = { wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), endpoint: 'ws://x.onion:8333', name: 'x' }
    let stale = true
    const headerSource = { status: () => ({ source: 'mesh+provider', stale }), voiceCount: () => 4, on () {} }
    const ss = new StatusServer({ config, bsvNodeClient: null, p2pEnabled: false, headerSource, chainTracker: tracker })
    assert.equal(ss._chainEndpoints.getPeerCount(), 0)
    stale = false
    assert.equal(ss._chainEndpoints.getPeerCount(), 4)
    // the real source counts authenticated, connected mesh peers
    peers.add('A'); peers.add('B', false)
    assert.equal(src.voiceCount(), 1)
  })
})

// ── M2: no direct BSV P2P from the send paths ───────────────

describe('M2 sends under allTor / p2p.enabled false never build a BSV client', () => {
  const clearnet = { wif: PrivateKey.fromRandom().toWif(), endpoint: 'ws://203.0.113.5:8333' }
  const factory = () => { throw new Error('BSVNodeClient constructed') }
  const txs = [{ label: 'Payment', hex: 'deadbeef' }]
  for (const [name, extra] of [['allTor', { allTor: true }], ['p2p.enabled false', { p2p: { enabled: false } }]]) {
    it(`${name}: Tor/ARC path with a Tor route`, async () => {
      const sent = []
      await sendTxs(txs, { config: { ...clearnet, ...extra }, dialPolicy: { hasTor: true }, torBroadcast: async (hex) => { sent.push(hex) }, bsvClientFactory: factory, log: () => {} })
      assert.deepEqual(sent, ['deadbeef'])
    })
    it(`${name}: refuses with the transaction hex when there is no Tor route`, async () => {
      await assert.rejects(sendTxs(txs, { config: { ...clearnet, ...extra }, dialPolicy: { hasTor: false }, torBroadcast: async () => {}, bsvClientFactory: factory, log: () => {} }), /BSV P2P is off.*deadbeef/s)
    })
  }
  it('default config still goes over BSV P2P (unchanged)', async () => {
    let built = 0
    const client = { on () {}, connect () { setImmediate(() => client.emit?.('handshake', { startHeight: 1 })) }, disconnect () {}, pushTx () {}, waitForSync: async () => {} }
    const c = Object.assign(new EventEmitter(), { connect () { setImmediate(() => c.emit('handshake', { startHeight: 1 })) }, disconnect () {}, pushTx () {}, waitForSync: async () => {} })
    await sendTxs(txs, { config: clearnet, dialPolicy: null, torBroadcast: async () => {}, bsvClientFactory: () => { built++; return c }, log: () => {}, settleMs: 1 })
    assert.equal(built, 1)
    void client
  })
})

// ── M1 + S5: daemon boots ───────────────────────────────────

async function bootChild ({ cfg, fast = 0, until, after, seed, ms = 25000 }) {
  const home = await mkdtemp(join(tmpdir(), 'alltor-boot-'))
  const rb = join(home, '.relay-bridge')
  await mkdir(rb, { recursive: true })
  const k = PrivateKey.fromRandom()
  const statusPort = 20000 + Math.floor(Math.random() * 20000)
  const config = { name: 'boot-test', wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), address: k.toPublicKey().toAddress(), endpoint: 'ws://your-bridge-ip:8333', meshId: '70016', port: statusPort + 1, statusPort, statusSecret: 'a'.repeat(64), dataDir: join(rb, 'data'), seedPeers: [], leafMode: true, ...cfg }
  if (seed) { const st = new PersistentStore(config.dataDir); await st.open(); await seed(st, config); await st.close() }
  await writeFile(join(rb, 'config.json'), JSON.stringify(config))
  const netLog = join(home, 'net.log')
  await writeFile(netLog, '')
  const args = ['--import', join(here, 'helpers', 'net-record.mjs'), '--import', join(here, '..', 'crypto-polyfill.js'), join(here, '..', 'cli.js'), 'start']
  const child = spawn(process.execPath, args, { env: { ...process.env, HOME: home, NET_LOG: netLog, FAST_TIMERS: String(fast) }, stdio: ['ignore', 'pipe', 'pipe'] })
  let out = ''
  child.stdout.on('data', d => { out += d })
  child.stderr.on('data', d => { out += d })
  const t0 = Date.now()
  const wait = async (re) => { while (!re.test(out) && Date.now() - t0 < ms) await new Promise(r => setTimeout(r, 150)) }
  await wait(/Status: http/)
  const get = (path, method = 'GET') => new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port: statusPort, path, method, headers: { authorization: 'Bearer ' + config.statusSecret, 'content-type': 'application/json' } }, (res) => { let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve({ status: res.statusCode, body: b })) })
    req.on('error', () => resolve({ status: 0, body: '' }))
    req.end(method === 'POST' ? JSON.stringify({ toAddress: k.toPublicKey().toAddress(), amount: 2000 }) : undefined)
  })
  const state = { out: () => out, get, home, config, netLog }
  if (until) await wait(until)
  if (after) await after(state)
  child.kill('SIGTERM')
  await new Promise(r => child.once('exit', r))
  const lines = (await readFile(netLog, 'utf8')).split('\n').filter(Boolean).map(l => JSON.parse(l))
  const result = { out, lines, home }
  return result
}
const loop = (h) => /^(127\.|localhost$|::1$|0\.0\.0\.0$|::$|\(new Resolver\)$)/.test(String(h))
const nonLocal = (lines) => lines.filter(l => (l.kind === 'connect' && !loop(l.host)) || l.kind === 'udp' || (l.kind === 'dns' && !loop(l.host)))

describe('daemon wiring (child process, offline)', () => {
  it('M1: with P2P on (default) StatusServer holds the client: /status bsvNode.enabled, and shutdown disconnects it', async () => {
    let status
    const r = await bootChild({ cfg: {}, after: async (s) => { status = JSON.parse((await s.get('/status')).body) } })
    try {
      assert.equal(status.bsvNode.enabled, true, 'the client reached StatusServer')
      assert.equal(status.headerSource.source, 'p2p')
      assert.equal(status.allTor, false)
      assert.match(r.out, /BSV P2P mode:/)
      assert.match(r.out, /BSV P2P client stopped/)
      assert.ok(!/\[ALL-TOR\]/.test(r.out))
    } finally { await rm(r.home, { recursive: true, force: true }) }
  })

  it('M1: StatusServer with a client gives broadcasts the P2P step', () => {
    const k = PrivateKey.fromRandom()
    const client = Object.assign(new EventEmitter(), { connectedCount: 2, bestHeight: 5 })
    const ss = new StatusServer({ config: { wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), endpoint: 'ws://1.2.3.4:8333' }, bsvNodeClient: client })
    assert.equal(ss._broadcastCtx().bsvNodeClient, client)
  })

  it('allTor on: /status shows P2P and Teranode off, no direct connection (dns.promises and resolve* recorded too)', async () => {
    let status
    const r = await bootChild({ cfg: { allTor: true, tor: { socks: '127.0.0.1:19061', dial: 'all' } }, until: /provider poll failed/, after: async (s) => { status = JSON.parse((await s.get('/status')).body) } })
    try {
      assert.equal(status.bsvNode.enabled, false)
      assert.equal(status.teranode.enabled, false)
      assert.equal(status.allTor, true)
      assert.equal(status.headerSource.stale, true)
      assert.match(r.out, /\[ALL-TOR\] no direct connections/)
      assert.deepEqual(nonLocal(r.lines), [])
      assert.ok(r.lines.some(l => l.kind === 'connect' && Number(l.port) === 19061))
    } finally { await rm(r.home, { recursive: true, force: true }) }
  })

  it('S5: a longer allTor run with every periodic timer fired (timers 100x faster) and operator routes exercised opens nothing but loopback and the SOCKS port', async () => {
    const seed = async (st, config) => {
      const addr = PrivateKey.fromWif(config.wif).toPublicKey().toAddress()
      const fund = new Transaction()
      fund.addOutput({ lockingScript: new P2PKH().lock(addr), satoshis: 100000 })
      fund.addInput({ sourceTransaction: Object.assign(new Transaction(), { outputs: [{ lockingScript: new P2PKH().lock(addr), satoshis: 100000 }] }), sourceOutputIndex: 0, sequence: 0xffffffff, unlockingScript: new (await import('@bsv/sdk')).Script() })
      const hex = fund.toHex()
      const txid = fund.id('hex')
      await st.putTx(txid, hex)
      await st.putUtxo({ txid, vout: 0, satoshis: 100000, scriptHex: new P2PKH().lock(addr).toHex(), address: addr })
    }
    const posts = []
    const r = await bootChild({
      cfg: { allTor: true, tor: { socks: '127.0.0.1:19062', dial: 'all' }, apps: [{ name: 'a', url: 'https://app.example/x' }] },
      fast: 100,
      seed,
      ms: 40000,
      after: async (s) => {
        posts.push(await s.get('/send', 'POST'))
        posts.push(await s.get('/register', 'POST'))
        posts.push(await s.get('/deregister', 'POST'))
        posts.push(await s.get('/publish-reachability', 'POST'))
        await new Promise(res => setTimeout(res, 12000)) // ~20 minutes of bridge time
      }
    })
    try {
      assert.equal(posts[0].status, 202, 'POST /send accepted as a job: ' + JSON.stringify(posts.map(p => p.status)))
      assert.deepEqual(nonLocal(r.lines), [], 'only loopback or the SOCKS port: ' + JSON.stringify(nonLocal(r.lines)))
      assert.ok(!/BSVNodeClient|BSV P2P: connected/.test(r.out))
      assert.ok(r.lines.some(l => l.kind === 'connect' && Number(l.port) === 19062))
    } finally { await rm(r.home, { recursive: true, force: true }) }
  })
})
