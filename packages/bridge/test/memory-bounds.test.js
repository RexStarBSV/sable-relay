import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { TxRelay, MempoolStore } from '../lib/tx-relay.js'
import { KeyedTokenBucket } from '../lib/rate-limit.js'

const hexOf = (bytes, fill = 'ab') => fill.repeat(bytes)
const fakePeers = () => Object.assign(new EventEmitter(), { peers: new Map(), broadcast: () => 0 })
const relay = (opts) => new TxRelay(fakePeers(), opts)

describe('MempoolStore', () => {
  it('stores bytes, returns the same hex, and tracks the total', () => {
    const m = new MempoolStore()
    m.set('a', 'deadbeef')
    assert.equal(m.get('a'), 'deadbeef')
    assert.equal(m.bytes, 4)
    assert.ok(Buffer.isBuffer(Map.prototype.get.call(m, 'a')), 'held as a Buffer, not a hex string')
    m.set('a', 'cafe')
    assert.equal(m.bytes, 2, 'replacing a body adjusts the total')
    m.delete('a')
    assert.equal(m.bytes, 0)
    assert.equal(m.get('a'), undefined)
  })

  it('yields hex when iterated, so GET /mempool readers see the same strings as get()', () => {
    const m = new MempoolStore()
    m.set('a', 'deadbeef'); m.set('b', 'cafe')
    assert.deepEqual([...m], [['a', 'deadbeef'], ['b', 'cafe']])
    assert.deepEqual([...m.entries()], [['a', 'deadbeef'], ['b', 'cafe']])
    assert.deepEqual([...m.values()], ['deadbeef', 'cafe'])
    assert.deepEqual([...m.keys()], ['a', 'b'])
    const seen = []
    m.forEach((hex, txid) => seen.push([txid, hex]))
    assert.deepEqual(seen, [['a', 'deadbeef'], ['b', 'cafe']])
    for (const [, rawHex] of m) assert.equal(typeof rawHex, 'string') // status-server sizes it as rawHex.length / 2
    assert.ok(Buffer.isBuffer(m.getRaw('a')))
  })

  it('refuses invalid hex instead of storing something else', () => {
    const m = new MempoolStore()
    assert.throws(() => m.set('x', 'abc'), /not valid hex/)
    assert.throws(() => m.set('y', 'zz'), /not valid hex/)
    assert.equal(m.size, 0)
    assert.equal(m.bytes, 0)
  })
})

describe('TxRelay mempool bounds', () => {
  it('evicts oldest first to stay inside the byte budget', () => {
    const r = relay({ maxMempoolBytes: 1000 })
    r._storeTx('t1', hexOf(400))
    r._storeTx('t2', hexOf(400))
    r._storeTx('t3', hexOf(400)) // 1200 > 1000: t1 must go
    assert.equal(r.getTx('t1'), null)
    assert.equal(r.getTx('t2'), hexOf(400))
    assert.equal(r.getTx('t3'), hexOf(400))
    assert.ok(r.mempool.bytes <= 1000)
  })

  it('still honours the count cap', () => {
    const r = relay({ maxMempool: 2, maxMempoolBytes: 10_000 })
    r._storeTx('t1', hexOf(10)); r._storeTx('t2', hexOf(10)); r._storeTx('t3', hexOf(10))
    assert.equal(r.mempool.size, 2)
    assert.equal(r.getTx('t1'), null)
  })

  it('does not hold a body larger than the whole budget, and says so', () => {
    const r = relay({ maxMempoolBytes: 100 })
    r._storeTx('small', hexOf(50))
    let told = null
    r.on('tx:not-held', (e) => { told = e })
    const warn = console.warn; console.warn = () => {}
    try { assert.equal(r._storeTx('huge', hexOf(101)), false) } finally { console.warn = warn }
    assert.deepEqual(told, { txid: 'huge', size: 101 })
    assert.equal(r.getTx('huge'), null)
    assert.equal(r.getTx('small'), hexOf(50), 'an oversized body does not evict what is held')
  })

  it('evicts chatter before a federation broadcast', () => {
    const r = relay({ maxMempool: 3, maxMempoolBytes: 10_000 })
    r.broadcastTx('own', hexOf(10)) // origin 'broadcast'
    r.broadcastTx('c1', hexOf(10), 'p2p-relay')
    r.broadcastTx('c2', hexOf(10), 'p2p-relay')
    r.broadcastTx('c3', hexOf(10), 'p2p-relay') // full: the oldest chatter goes, not 'own'
    assert.equal(r.getTx('own'), hexOf(10))
    assert.equal(r.getTx('c1'), null)
    assert.equal(r.mempool.size, 3)
  })

  it('still evicts broadcasts when nothing else is held', () => {
    const r = relay({ maxMempool: 2, maxMempoolBytes: 10_000 })
    r.broadcastTx('b1', hexOf(10)); r.broadcastTx('b2', hexOf(10)); r.broadcastTx('b3', hexOf(10))
    assert.equal(r.mempool.size, 2)
    assert.equal(r.getTx('b1'), null)
  })

  it('defaults to a 256 MiB budget', () => {
    assert.equal(relay()._maxMempoolBytes, 256 * 1024 * 1024)
  })
})

describe('KeyedTokenBucket self-pruning', () => {
  it('drops idle buckets without anyone calling prune()', () => {
    const t0 = 1_000_000
    const k = new KeyedTokenBucket({ capacity: 5, refillPerSec: 1, now: t0, pruneEveryMs: 60_000, maxIdleMs: 600_000 })
    for (let i = 0; i < 100; i++) k.take(`peer${i}`, 1, t0)
    assert.equal(k._buckets.size, 100)
    k.take('fresh', 1, t0 + 700_000) // past both the prune interval and the idle limit
    assert.equal(k._buckets.size, 1, 'only the fresh key remains')
  })

  it('keeps buckets that are still active', () => {
    const t0 = 1_000_000
    const k = new KeyedTokenBucket({ capacity: 5, refillPerSec: 1, now: t0, pruneEveryMs: 60_000, maxIdleMs: 600_000 })
    k.take('busy', 1, t0)
    k.take('busy', 1, t0 + 590_000)
    k.take('other', 1, t0 + 650_000)
    assert.ok(k._buckets.has('busy'), 'used 60 s ago, inside the idle limit')
  })
})

describe('BSV P2P shared tx cache bounds', () => {
  it('holds bodies as Buffers inside a byte cap, oldest out first', async () => {
    const { BSVNodeClient } = await import('../lib/bsv-node-client.js')
    const c = new BSVNodeClient({ txCacheMaxBytes: 1000 })
    c._cacheTx('t1', hexOf(400)); c._cacheTx('t2', hexOf(400)); c._cacheTx('t3', hexOf(400))
    assert.equal(c._txCache.has('t1'), false, '1200 > 1000: the oldest goes')
    assert.ok(c._txCache.bytes <= 1000)
    assert.ok(Buffer.isBuffer(c._txCache.getRaw('t3')))
    c._cacheTx('huge', hexOf(1001))
    assert.equal(c._txCache.has('huge'), false, 'larger than the whole cap: not held')
    assert.equal(c._txCache.has('t3'), true, 'and it evicts nothing')
  })

  it('keeps the 500-entry count cap and a 64 MiB default byte cap', async () => {
    const { BSVNodeClient } = await import('../lib/bsv-node-client.js')
    const c = new BSVNodeClient()
    assert.equal(c._txCacheMaxBytes, 64 * 1024 * 1024)
    for (let i = 0; i < 510; i++) c._cacheTx(`t${i}`, hexOf(10))
    assert.equal(c._txCache.size, 500)
  })

  it('a peer serves getdata from the cache Buffer without a hex round trip', async () => {
    const { BSVPeer } = await import('../lib/bsv-peer.js')
    const { MempoolStore } = await import('../lib/tx-relay.js')
    const cache = new MempoolStore()
    const txid = 'aa'.repeat(32)
    cache.set(txid, 'deadbeef')
    const p = new BSVPeer({ sharedTxCache: cache })
    const sent = []
    p._sendMessage = (cmd, payload) => sent.push([cmd, payload])
    const payload = Buffer.alloc(37)
    payload[0] = 1; payload.writeUInt32LE(1, 1)
    Buffer.from(txid, 'hex').reverse().copy(payload, 5)
    p._onGetdata(payload)
    assert.equal(sent.length, 1)
    assert.equal(sent[0][0], 'tx')
    assert.equal(sent[0][1].toString('hex'), 'deadbeef')
  })
})

describe('BSV P2P receive buffer', () => {
  const MAGIC = Buffer.from('e3e1f3e8', 'hex')
  const frame = async (command, payload) => {
    const { createHash } = await import('node:crypto')
    const sha256d = (b) => createHash('sha256').update(createHash('sha256').update(b).digest()).digest()
    const header = Buffer.alloc(24)
    MAGIC.copy(header, 0)
    header.write(command, 4, 'ascii')
    header.writeUInt32LE(payload.length, 16)
    sha256d(payload).subarray(0, 4).copy(header, 20)
    return Buffer.concat([header, payload])
  }
  const livePeer = async () => {
    const { BSVPeer } = await import('../lib/bsv-peer.js')
    const p = new BSVPeer()
    p.on('error', () => {})
    return p
  }

  it('joins a large message once, not once per chunk', async () => {
    const p = await livePeer()
    const body = Buffer.alloc(4 * 1024 * 1024, 7) // not a real tx; the 'tx' handler only hashes and hexes it
    const msg = await frame('tx', body)
    let got = null
    p.on('tx', (t) => { got = t })
    const concat = Buffer.concat
    let copied = 0
    Buffer.concat = (list, len) => { const r = concat(list, len); copied += r.length; return r }
    try {
      for (let i = 0; i < msg.length; i += 65536) p._onData(msg.subarray(i, i + 65536))
    } finally { Buffer.concat = concat }
    assert.ok(got, 'the message arrived')
    assert.equal(got.rawHex.length, body.length * 2)
    assert.ok(copied <= 2 * msg.length, `copied ${copied} bytes for a ${msg.length}-byte message`)
  })

  it('still parses messages split across and packed into chunks', async () => {
    const p = await livePeer()
    const seen = []
    p.on('tx', (t) => seen.push(t.rawHex))
    const a = await frame('tx', Buffer.from('aabbcc', 'hex'))
    const b = await frame('tx', Buffer.from('ddeeff00', 'hex'))
    const both = Buffer.concat([a, b])
    for (let i = 0; i < both.length; i += 5) p._onData(both.subarray(i, i + 5))
    p._onData(Buffer.concat([a, b]))
    assert.deepEqual(seen, ['aabbcc', 'ddeeff00', 'aabbcc', 'ddeeff00'])
  })

  it('disconnects a peer that announces a payload over the cap instead of buffering it', async () => {
    const { BSVPeer } = await import('../lib/bsv-peer.js')
    const p = new BSVPeer({ maxPayloadBytes: 1000 })
    let err = null
    p.on('error', (e) => { err = e })
    const header = Buffer.alloc(24)
    MAGIC.copy(header, 0); header.write('tx', 4, 'ascii'); header.writeUInt32LE(1001, 16)
    p._onData(header)
    assert.match(String(err?.message), /exceeds 1000/)
    assert.equal(p._destroyed, true)
    assert.equal(p._buffer.length + p._chunksLen, 0, 'nothing held')
  })
})

describe('mesh send queue bound', () => {
  const fakeWs = (bufferedAmount) => Object.assign(new EventEmitter(), {
    readyState: 1, bufferedAmount, sent: [], terminated: false,
    send (d) { this.sent.push(d) }, terminate () { this.terminated = true }, close () {}
  })

  it('drops a peer whose send queue is over the cap instead of queueing more', async () => {
    const { PeerConnection } = await import('../lib/peer-connection.js')
    const ws = fakeWs(2000)
    const c = new PeerConnection({ endpoint: 'ws://x', pubkeyHex: 'ab'.repeat(33), socket: ws, maxBufferedBytes: 1000 })
    const warn = console.warn; console.warn = () => {}
    try { assert.equal(c.send({ type: 'ping' }), false) } finally { console.warn = warn }
    assert.equal(ws.terminated, true)
    assert.equal(ws.sent.length, 0)
  })

  it('sends normally under the cap, with a 64 MiB default', async () => {
    const { PeerConnection } = await import('../lib/peer-connection.js')
    const ws = fakeWs(10)
    const c = new PeerConnection({ endpoint: 'ws://x', pubkeyHex: 'ab'.repeat(33), socket: ws })
    assert.equal(c._maxBufferedBytes, 64 * 1024 * 1024)
    assert.equal(c.send({ type: 'ping' }), true)
    assert.equal(ws.sent.length, 1)
    assert.equal(ws.terminated, false)
  })
})

describe('BSV P2P peer maintenance', () => {
  const client = async () => {
    const { BSVNodeClient } = await import('../lib/bsv-node-client.js')
    const c = new BSVNodeClient()
    c._discoverPeers = async () => [{ host: '10.0.0.1', port: 8333 }]
    c._saveGoodPeers = () => {}
    c.dials = []
    c._connectToPeer = (host, port) => { c.dials.push(host) }
    return c
  }

  it('walks a full 50,000-entry addr pool in linear time, one dial per host', async () => {
    const c = await client()
    for (let i = 0; i < 50000; i++) c._addrPoolAdd(`10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}:8333`)
    const t = Date.now()
    await c._maintainPeers()
    const ms = Date.now() - t
    assert.equal(c.dials.length, 50000, '10.0.0.1 from DNS and the pool is dialled once')
    assert.equal(new Set(c.dials).size, c.dials.length)
    assert.ok(ms < 2000, `took ${ms} ms (the quadratic scan took about 8 s)`)
  })

  it('forgets cooldowns that expired longer ago than the longest cooldown', async () => {
    const c = await client()
    const now = Date.now()
    c._peerCooldown.set('old', { until: now - c._maxCooldownMs - 1, delay: 30000 })
    c._peerCooldown.set('recent', { until: now - 1000, delay: 60000 })
    c._peerCooldown.set('active', { until: now + 1000, delay: 30000 })
    c._pruneCooldowns(now)
    assert.deepEqual([...c._peerCooldown.keys()].sort(), ['active', 'recent'])
  })
})

describe('status server SPV cache', () => {
  it('stays at 10,000 entries on every path', async () => {
    const { StatusServer } = await import('../lib/status-server.js')
    const s = new StatusServer({})
    for (let i = 0; i < 10_050; i++) s._cacheSpv(`tx${i}`, { i })
    assert.equal(s._spvCache.size, 10_000)
    assert.equal(s._spvCache.has('tx0'), false)
    assert.deepEqual(s._spvCache.get('tx10049'), { i: 10049 })
  })
})
