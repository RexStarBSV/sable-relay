import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { PrivateKey } from '@bsv/sdk'
import { GossipManager } from '../lib/gossip.js'

const SELF = PrivateKey.fromRandom().toPublicKey().toString()
const pk = (n) => '02' + String(n).padStart(2, '0').repeat(32)

function make (opts = {}) {
  const pm = new EventEmitter()
  pm.peers = new Map()
  pm.broadcast = () => 0
  const g = new GossipManager(pm, { privKey: PrivateKey.fromRandom(), pubkeyHex: SELF, endpoint: 'ws://self.example:8333', ...opts })
  return g
}
// A relayed peer list from a connected peer puts entries in the directory.
function learn (g, ...keys) {
  g.peerManager.emit('peer:message', { pubkeyHex: pk(99), message: { type: 'peers', peers: keys.map(k => ({ pubkeyHex: k, endpoint: 'ws://h' + k.slice(2, 6) + '.example:8333', meshId: '70016' })) } })
}
const has = (g, k, o) => g.getDirectory(o).some(e => e.pubkeyHex === k)
const fail = (g, k, n) => { for (let i = 0; i < n; i++) g.noteReachability(k, false) }

describe('gossip reachability', () => {
  it('leaves out an announced but never-reachable entry after the fail threshold, and keeps it stored', () => {
    const g = make()
    learn(g, pk(1))
    fail(g, pk(1), 5)
    assert.equal(has(g, pk(1)), true, 'still there below the threshold')
    fail(g, pk(1), 1)
    assert.equal(has(g, pk(1)), false)
    assert.equal(g.directorySize(), 0)
    assert.equal(has(g, pk(1), { includeUnreachable: true }), true, 'the prober still sees it')
  })
  it('never leaves out a reachable entry', () => {
    const g = make()
    learn(g, pk(2))
    g.noteReachability(pk(2), true)
    fail(g, pk(2), 50)
    assert.equal(has(g, pk(2)), true, 'reached recently, so failures alone do not remove it')
  })
  it('keeps an entry after one transient failure, and with no probe at all', () => {
    const g = make()
    learn(g, pk(3), pk(4))
    g.noteReachability(pk(3), false)
    assert.equal(has(g, pk(3)), true)
    assert.equal(has(g, pk(4)), true)
  })
  it('brings an excluded entry back after one success', () => {
    const g = make()
    learn(g, pk(5))
    fail(g, pk(5), 6)
    assert.equal(has(g, pk(5)), false)
    g.noteReachability(pk(5), true)
    assert.equal(has(g, pk(5)), true)
    g.noteReachability(pk(5), false)
    assert.equal(has(g, pk(5)), true, 'failCount was reset')
  })
  it('leaves out a once-reachable entry that has failed since and not been reached for the max age', () => {
    const g = make({ directoryUnreachableMaxAgeMs: 1000 })
    learn(g, pk(6))
    g.noteReachability(pk(6), true)
    g.noteReachability(pk(6), false)
    assert.equal(has(g, pk(6)), true)
    g._reach.get(pk(6)).lastReachable = Date.now() - 2000
    assert.equal(has(g, pk(6)), false)
  })
  it('a re-announce or relayed list does not reset reachability', () => {
    const g = make()
    learn(g, pk(7))
    fail(g, pk(7), 6)
    g._lastPeersFrom.clear()
    learn(g, pk(7))
    assert.equal(has(g, pk(7)), false)
  })
  it('does not relay an excluded entry in a peers response', () => {
    const g = make()
    learn(g, pk(8), pk(9))
    fail(g, pk(8), 6)
    const sent = []
    g.peerManager.peers.set(pk(50), { send: m => sent.push(m) })
    g._onGetPeers(pk(50))
    const keys = sent[0].peers.map(p => p.pubkeyHex)
    assert.ok(keys.includes(pk(9)) && !keys.includes(pk(8)))
    assert.equal('failCount' in sent[0].peers[0], false)
  })
  it('never excludes a configured seed, and noteReachability ignores an unknown key', () => {
    const g = make()
    g.addSeed({ pubkeyHex: pk(10), endpoint: 'ws://seed.example:8333' })
    fail(g, pk(10), 100)
    assert.equal(has(g, pk(10)), true)
    g.noteReachability(pk(77), false)
    assert.equal(g._reach.has(pk(77)), false)
  })
  it('never excludes self', () => {
    const g = make()
    g._directory.set(SELF, { pubkeyHex: SELF, endpoint: 'ws://self.example:8333', meshId: '70016', lastSeen: Date.now() })
    fail(g, SELF, 100)
    assert.equal(has(g, SELF), true)
  })
})

describe('mesh-summary probe feeds reachability', () => {
  it('calls onProbe with ok=true for a good status and ok=false for a failure', async () => {
    const { MeshSummary } = await import('../lib/mesh-summary.js')
    const calls = []
    const ms = new MeshSummary({
      getBridges: () => [{ url: 'http://good.example:9333', pubkeyHex: pk(1) }, { url: 'http://bad.example:9333', pubkeyHex: pk(2) }, { url: 'http://nokey.example:9333' }],
      fetchPeer: async (u) => { if (u.includes('bad') || u.includes('nokey')) throw new Error('socks: general failure'); return { ok: true, json: async () => ({ bridge: { pubkeyHex: pk(1) } }) } },
      onProbe: (b, ok) => calls.push([b.pubkeyHex, ok]),
      isActive: () => true
    })
    for (const b of ms._getBridges()) await ms._fetchOne(b)
    assert.deepEqual(calls, [[pk(1), true], [pk(2), false]])
  })
})
