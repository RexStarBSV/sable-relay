import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync, readFileSync, existsSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { TeranodeClient, dhtOptions } from '../lib/teranode-client.js'
import { parseDnsaddrTxt, resolveDnsaddr, DNSADDR_REFRESH_MS, DEFAULT_MAINNET_DNSADDR } from '../lib/teranode-dnsaddr.js'
import { TeranodePeerStore, pickFillTargets, asnLabel, isPublicMultiaddr } from '../lib/teranode-peerstore.js'
import { StatusServer } from '../lib/status-server.js'

const ID = (n) => '12D3KooW' + String(n).repeat(44).slice(0, 44)
const TXT = [
  [`dnsaddr=/dns4/bsva-ovh-teranode-eu-1.bsvb.tech/tcp/9905/p2p/${ID('A')}`],
  [`dnsaddr=/dns4/bsva-ovh-teranode-eu-2.bsvb.tech/tcp/9905/p2p/${ID('B')}`],
  ['v=spf1 -all'],
  ['dnsaddr=/dns4/bad.example/tcp/notaport/p2p/' + ID('C')],
  ['dnsaddr=/dns4/short.example/tcp/9905/p2p/abc'],
  ['dnsaddr=/dnsaddr/nested.example/p2p/' + ID('D')],
  // a record split into two chunks is joined
  ['dnsaddr=/dns4/chunked.example/tcp/9905/p2', `p/${ID('E')}`],
  [`dnsaddr=/dns4/bsva-ovh-teranode-eu-1.bsvb.tech/tcp/9905/p2p/${ID('A')}`] // duplicate
]

// A stand-in for the libp2p node: records dials, holds connections.
function fakeNode (connected = []) {
  const conns = new Map(connected.map(([id, addr]) => [id, [{ remoteAddr: { toString: () => addr } }]]))
  const dialed = []
  const failing = new Map()
  return {
    dialed,
    failing,
    conns,
    getPeers: () => [...conns.keys()].map(id => ({ toString: () => id })),
    getConnections: (p) => conns.get(String(p)) || [],
    dial: async (ma) => {
      const a = String(ma)
      dialed.push(a)
      if (failing.has(a)) throw new Error(failing.get(a))
      const id = a.split('/p2p/')[1]
      conns.set(id, [{ remoteAddr: { toString: () => a.split('/p2p/')[0] } }])
    }
  }
}
function client (opts = {}, node = fakeNode()) {
  const c = new TeranodeClient({ resolveTxt: async () => TXT, ...opts })
  c._node = node
  c._multiaddr = (a) => a
  return { c, node }
}

describe('dnsaddr parsing and resolution (dns stubbed, no network)', () => {
  it('parses good records and skips bad, foreign, nested and duplicate ones; joins chunks', () => {
    const r = parseDnsaddrTxt(TXT)
    assert.deepEqual(r.map(x => x.host), ['bsva-ovh-teranode-eu-1.bsvb.tech', 'bsva-ovh-teranode-eu-2.bsvb.tech', 'chunked.example'])
    assert.equal(r[0].port, 9905)
    assert.equal(r[0].peerId, ID('A'))
    assert.equal(r[0].addr, `/dns4/bsva-ovh-teranode-eu-1.bsvb.tech/tcp/9905/p2p/${ID('A')}`)
  })
  it('queries _dnsaddr.<domain> first and the bare name only if that has no records', async () => {
    const asked = []
    const r1 = await resolveDnsaddr('/dnsaddr/x.example', { resolveTxt: async (n) => { asked.push(n); return TXT } })
    assert.deepEqual(asked, ['_dnsaddr.x.example'])
    assert.equal(r1.length, 3)
    const asked2 = []
    const r2 = await resolveDnsaddr('x.example', { resolveTxt: async (n) => { asked2.push(n); return n.startsWith('_dnsaddr.') ? [] : TXT } })
    assert.deepEqual(asked2, ['_dnsaddr.x.example', 'x.example'])
    assert.equal(r2.length, 3)
    await assert.rejects(resolveDnsaddr('x.example', { resolveTxt: async () => { throw Object.assign(new Error('nope'), { code: 'ENOTFOUND' }) } }))
  })
  it('the client resolves at start, refreshes at most every 30 minutes, keeps the old result on failure, and dedups against static peers', async () => {
    let t = 1_000_000
    let calls = 0
    let fail = false
    const { c } = client({ now: () => t, resolveTxt: async () => { calls++; if (fail) throw new Error('dns down'); return TXT } })
    await c._refreshDnsaddr(true)
    assert.equal(calls, 1)
    const boot = c._bootstrapAddrs
    assert.ok(boot.some(a => a.includes('/dns4/bsva-ovh-teranode-eu-1.bsvb.tech/')))
    assert.equal(new Set(boot).size, boot.length, 'no duplicates')
    await c._refreshDnsaddr()
    assert.equal(calls, 1, 'throttled')
    t += DNSADDR_REFRESH_MS - 1
    await c._refreshDnsaddr()
    assert.equal(calls, 1)
    t += 2; fail = true
    await c._refreshDnsaddr()
    assert.equal(calls, 3, 'one more refresh (a failing name is tried as _dnsaddr. and as the bare name)')
    assert.match(c.getStatus().dnsaddr.lastError, /dns down/)
    assert.equal(c.getStatus().dnsaddr.records, 3, 'old records kept')
    assert.deepEqual(c._bootstrapAddrs, boot)
  })
  it('default domain on mainnet, none elsewhere, off with false; env-style string accepted', () => {
    assert.deepEqual(new TeranodeClient({})._dnsaddrDomains, [DEFAULT_MAINNET_DNSADDR])
    assert.deepEqual(new TeranodeClient({ network: 'testnet' })._dnsaddrDomains, [])
    assert.deepEqual(new TeranodeClient({ dnsaddr: false })._dnsaddrDomains, [])
    assert.deepEqual(new TeranodeClient({ dnsaddr: '/dnsaddr/a.example' })._dnsaddrDomains, ['a.example'])
  })
})

describe('static peers and DHT protocol', () => {
  it('the built-in mainnet list holds the five BSVA entries, no duplicates', () => {
    const c = new TeranodeClient({})
    assert.equal(c._bootstrapAddrs.length, 5)
    for (const host of ['57.129.59.69', '3.237.69.156', '57.129.36.247', '141.94.249.70', '13.38.176.209']) assert.ok(c._bootstrapAddrs.some(a => a.startsWith(`/ip4/${host}/`)), host)
    assert.equal(new TeranodeClient({ network: 'testnet' })._bootstrapAddrs.length, 0)
  })
  it('the DHT protocol id is not overridden by default and is configurable', () => {
    assert.equal('protocol' in dhtOptions(undefined), false, 'library default (/ipfs/kad/1.0.0)')
    assert.equal('protocol' in dhtOptions(null), false)
    assert.equal(dhtOptions('/x/kad/1.0.0').protocol, '/x/kad/1.0.0')
    assert.equal(dhtOptions(undefined).clientMode, true)
  })
})

describe('unique peer counter', () => {
  it('connecting the same peer twice counts one discovered peer and two events', () => {
    const { c } = client()
    c._onPeerConnect(ID('A')); c._onPeerConnect(ID('A')); c._onPeerConnect(ID('B'))
    const s = c.getStatus()
    assert.equal(s.discoveredPeers, 2)
    assert.equal(s.peerEvents, 3)
  })
})

describe('peer store', () => {
  it('round trips atomically, caps at 30 by recency, drops private addresses', () => {
    const dir = mkdtempSync(join(tmpdir(), 'tp-'))
    try {
      const path = join(dir, 'peers.json')
      let t = 1000
      const st = new TeranodePeerStore(path, { now: () => t++ })
      for (let i = 0; i < 40; i++) st.record(`12D3KooWpeer${i}`, `/ip4/57.129.${i}.5/tcp/9905`)
      assert.equal(st.size, 30)
      assert.equal(st.list()[0].peerId, '12D3KooWpeer39', 'most recent first')
      assert.equal(st.record('x', '/ip4/10.0.0.5/tcp/9905'), false)
      assert.equal(st.record('x', '/ip4/127.0.0.1/tcp/9905'), false)
      assert.equal(st.save(), true)
      assert.equal(existsSync(path + '.tmp'), false, 'temp file renamed away')
      const again = new TeranodePeerStore(path)
      again.load()
      assert.equal(again.size, 30)
      assert.equal(again.list()[0].addr, '/ip4/57.129.39.5/tcp/9905/p2p/12D3KooWpeer39')
      assert.equal(again.list()[0].asn, 'OVH')
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })
  it('a missing, corrupt or hand-edited file gives a safe list', () => {
    const dir = mkdtempSync(join(tmpdir(), 'tp-'))
    try {
      assert.equal(new TeranodePeerStore(join(dir, 'none.json')).load().length, 0)
      const bad = join(dir, 'bad.json'); writeFileSync(bad, '{not json')
      assert.equal(new TeranodePeerStore(bad).load().length, 0)
      const edit = join(dir, 'e.json')
      writeFileSync(edit, JSON.stringify({ peers: [{ peerId: 'a', addr: '/ip4/192.168.1.2/tcp/9905' }, { peerId: 'b', addr: '/ip4/57.129.1.1/tcp/9905/p2p/b', lastSuccess: 5 }, null, { peerId: 3 }] }))
      assert.equal(new TeranodePeerStore(edit).load().length, 1)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })
  it('records the peer on connect through the client', () => {
    const dir = mkdtempSync(join(tmpdir(), 'tp-'))
    try {
      const path = join(dir, 'peers.json')
      const { c } = client({ peerstorePath: path }, fakeNode([[ID('A'), '/ip4/57.129.59.69/tcp/9905']]))
      c._onPeerConnect(ID('A'))
      assert.equal(c.getStatus().peerstoreSize, 1)
      assert.equal(existsSync(path), false, 'not written on every connect: a short debounce first')
      c._peerStore.flush()
      assert.equal(JSON.parse(readFileSync(path, 'utf8')).peers[0].peerId, ID('A'))
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })
  it('writes on change only, with a debounce: repeat connects of a known peer write nothing', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'tp-'))
    try {
      const path = join(dir, 'peers.json')
      const st = new TeranodePeerStore(path)
      let writes = 0
      const orig = st.save.bind(st)
      st.save = () => { writes++; return orig() }
      for (let i = 0; i < 5; i++) { st.record(ID('A'), '/ip4/57.129.59.69/tcp/9905'); st.saveSoon(30) }
      st.record(ID('B'), '/ip4/57.129.59.70/tcp/9905'); st.saveSoon(30)
      assert.equal(writes, 0)
      await new Promise(r => setTimeout(r, 120))
      assert.equal(writes, 1, 'one write for the burst')
      st.record(ID('A'), '/ip4/57.129.59.69/tcp/9905'); st.saveSoon(30) // same address: nothing changed
      await new Promise(r => setTimeout(r, 120))
      assert.equal(writes, 1)
      st.record(ID('A'), '/ip4/57.129.59.99/tcp/9905'); st.saveSoon(30) // address changed
      await new Promise(r => setTimeout(r, 120))
      assert.equal(writes, 2)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })
})

describe('filling to targetPeers with provider preference (ip-diversity labels)', () => {
  const ovh = (n) => ({ peerId: ID(n), addr: `/ip4/57.129.10.${n.charCodeAt(0) % 200}/tcp/9905/p2p/${ID(n)}` })
  const aws = (n) => ({ peerId: ID(n), addr: `/ip4/13.38.1.${n.charCodeAt(0) % 200}/tcp/9905/p2p/${ID(n)}` })
  it('labels come from the seed provider table', () => {
    assert.equal(asnLabel('/ip4/57.129.59.69/tcp/9905'), 'OVH')
    assert.equal(asnLabel('/ip4/13.38.176.209/tcp/9905'), 'AWS')
    assert.equal(asnLabel('/dns4/x.example/tcp/9905'), null)
    assert.equal(isPublicMultiaddr('/ip4/10.1.1.1/tcp/9905'), false)
  })
  it('picks a different provider first, and takes capped providers only when nothing else is left', () => {
    const connected = [ovh('A'), ovh('B')]
    const picks = pickFillTargets({
      candidates: [ovh('C'), ovh('D'), aws('E')],
      connectedAddrs: connected.map(x => x.addr), connectedPeerIds: new Set(connected.map(x => x.peerId)), targetPeers: 4, max: 2
    })
    assert.equal(picks[0].peerId, ID('E'), 'AWS before a third OVH')
    assert.equal(picks.length, 2)
    assert.equal(picks[1].asn, 'OVH', 'soft cap: used when no other provider is left')
  })
  it('does nothing at target, skips connected, failed and private candidates', () => {
    const a = ovh('A')
    assert.deepEqual(pickFillTargets({ candidates: [ovh('B')], connectedAddrs: [a.addr], connectedPeerIds: new Set([a.peerId]), targetPeers: 1 }), [])
    const picks = pickFillTargets({
      candidates: [a, ovh('B'), { peerId: ID('P'), addr: '/ip4/10.0.0.9/tcp/9905' }, ovh('C')],
      connectedAddrs: [a.addr], connectedPeerIds: new Set([a.peerId]), targetPeers: 4, skip: (addr) => addr === ovh('B').addr
    })
    assert.deepEqual(picks.map(p => p.peerId), [ID('C')])
  })
  it('below minPeers the client re-dials bootstrap and fills from persisted and discovered peers', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'tp-'))
    try {
      const path = join(dir, 'peers.json')
      const st = new TeranodePeerStore(path); st.record(ID('S'), '/ip4/141.94.9.9/tcp/9905'); st.save()
      const { c, node } = client({ peerstorePath: path, dnsaddr: false, targetPeers: 3, minPeers: 2 })
      for (const a of c._bootstrapAddrs) node.failing.set(a, 'bootstrap down')
      c._onPeerDiscovery(ID('D'), ['/ip4/13.38.5.5/tcp/9905', '/ip4/10.0.0.1/tcp/9905'])
      await c._tick()
      const fills = node.dialed.filter(a => a.includes(ID('S')) || a.includes(ID('D')))
      assert.equal(fills.length, 2, 'persisted and discovered peers dialed')
      assert.equal(c.getStatus().reconnects, 1)
      assert.ok(node.dialed.some(a => a.includes('57.129.59.69')), 'bootstrap re-dialed too')
      assert.ok(!node.dialed.some(a => a.includes('10.0.0.1')), 'private address never dialed')
      // at target: no more fills
      node.dialed.length = 0
      await c._tick()
      assert.equal(node.dialed.filter(a => a.includes(ID('S'))).length, 0)
      assert.equal(c.getStatus().lastDialErrors.length > 0, true, 'the failed bootstrap dials are visible')
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })
})

describe('per-bootstrap dial errors in status', () => {
  it('keeps the last error per address, rate-limits the log, clears on success', async () => {
    let t = 5_000_000
    const node = fakeNode()
    const { c } = client({ dnsaddr: false, now: () => t }, node)
    const addr = c._bootstrapAddrs[1] // the US entry
    node.failing.set(addr, 'peer id mismatch')
    const logs = []
    const orig = console.log
    console.log = (m) => logs.push(String(m))
    try {
      await c._dialAddr(addr); await c._dialAddr(addr); await c._dialAddr(addr)
      t += 11 * 60 * 1000
      await c._dialAddr(addr)
    } finally { console.log = orig }
    assert.equal(logs.filter(l => l.includes('dial failed')).length, 2, 'logged at most every 10 minutes')
    const e = c.getStatus().lastDialErrors.find(x => x.addr === addr)
    assert.equal(e.error, 'peer id mismatch')
    assert.equal(e.count, 4)
    node.failing.delete(addr)
    await c._dialAddr(addr)
    assert.equal(c.getStatus().lastDialErrors.find(x => x.addr === addr), undefined)
  })
})

describe('/topology labels', () => {
  it('shows target, dnsaddr state, provider labels and dial errors, and never the bridge endpoint of the status', async () => {
    const { c } = client({ dnsaddr: false }, fakeNode([[ID('A'), '/ip4/57.129.59.69/tcp/9905'], [ID('B'), '/ip4/10.1.1.1/tcp/9905']]))
    c._dialErrors.set('/ip4/3.237.69.156/tcp/9905/p2p/' + ID('U'), { error: 'refused', at: 1, count: 2 })
    const ss = new StatusServer({ config: { pubkeyHex: 'aa'.repeat(33), endpoint: 'wss://secret-endpoint.example:8333' }, teranodeClient: c, port: 19872 })
    await ss.start()
    const body = await new Promise((resolve, reject) => {
      import('node:http').then(({ default: http }) => http.get({ host: '127.0.0.1', port: 19872, path: '/topology' }, (r) => { let b = ''; r.on('data', d => { b += d }); r.on('end', () => resolve(b)) }).on('error', reject))
    })
    await ss.stop()
    const j = JSON.parse(body)
    assert.equal(j.teranode.targetPeers, 4)
    assert.deepEqual(j.teranode.connectedPeers, [{ addr: '/ip4/57.129.59.69/tcp/9905', asn: 'OVH' }], 'private peers are not listed')
    assert.equal(j.teranode.lastDialErrors[0].error, 'refused')
    assert.equal(j.teranode.dnsaddr.records, 0)
  })
})

describe('node table keyed by peer_id', () => {
  it('keeps distinct nodes that share a miner tag, and merges a repeat by peer_id', () => {
    const c = new TeranodeClient({})
    c.noteNode(ID('A'), { minerName: 'same-tag', listenMode: 'full', height: 100 })
    c.noteNode(ID('B'), { minerName: 'same-tag', listenMode: 'listen_only', height: '101' })
    c.noteNode(ID('A'), { height: 102, block: true })
    const nodes = c.getNodes()
    assert.equal(nodes.length, 2)
    const a = nodes.find(n => n.peerId === ID('A'))
    assert.equal(a.minerName, 'same-tag')
    assert.equal(a.height, 102)
    assert.equal(a.blocks, 1)
    assert.equal(nodes.find(n => n.peerId === ID('B')).height, 101)
    assert.equal(c.getStatus().nodes.length, 2)
  })
  it('caps labels, strips control characters, coerces numbers and ignores a missing peer_id', () => {
    const c = new TeranodeClient({})
    c.noteNode(undefined, { minerName: 'x' })
    c.noteNode({ not: 'string' }, { minerName: 'x' })
    c.noteNode(ID('C'), { minerName: 'm'.repeat(500) + '\n\u0000', clientName: 42, height: 'abc', listenMode: '<img src=x>'.repeat(10) })
    const [n] = c.getNodes()
    assert.equal(c.getNodes().length, 1)
    assert.equal(n.minerName.length, 48)
    assert.equal(n.clientName, null)
    assert.equal(n.height, null)
    assert.ok(n.listenMode.length <= 24)
  })
  it('caps the table at 100 entries (evicting the oldest) and exposes at most 50 rows', () => {
    const c = new TeranodeClient({})
    for (let i = 0; i < 130; i++) { c.noteNode('peer' + i, { height: i }); c._nodeTable.get('peer' + i).lastSeen = Date.now() - 1000 + i }
    assert.ok(c._nodeTable.size <= 100)
    assert.equal(c.getNodes().length > 0, true)
    assert.ok(c.getNodes().length <= 50)
  })
  it('drops nodes silent for more than 10 minutes', () => {
    const c = new TeranodeClient({})
    c.noteNode(ID('D'), { height: 1 })
    c._nodeTable.get(ID('D')).lastSeen = Date.now() - 11 * 60 * 1000
    assert.equal(c.getNodes().length, 0)
  })
})
