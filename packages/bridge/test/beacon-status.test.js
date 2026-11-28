import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { PrivateKey } from '@bsv/sdk'
import { StatusServer } from '../lib/status-server.js'
import { GossipManager } from '../lib/gossip.js'

const TEST_CONFIG = {
  pubkeyHex: 'aa'.repeat(33),
  endpoint: 'wss://test-bridge.example.com:8333',
  meshId: '70016'
}

function mockPeerManager (connected = 0) {
  const pm = new EventEmitter()
  pm.peers = new Map()
  pm.connectedCount = () => connected
  return pm
}

// ── /status beacon field ────────────────────────────
describe('beacon status', () => {
  it('reports not-registered / not-broadcasting by default', async () => {
    const server = new StatusServer({ config: TEST_CONFIG })
    const { beacon } = (await server.getStatus()).bridge
    assert.equal(beacon.registered, false)
    assert.equal(beacon.broadcasting, false)
    assert.equal(beacon.reach, 0)
    assert.equal(beacon.registrationTxid, null)
    assert.equal(beacon.lastAnnounceAt, null)
  })

  it('reports registered + broadcasting when registered, announcing, and peered', async () => {
    const server = new StatusServer({
      config: TEST_CONFIG,
      peerManager: mockPeerManager(3),
      gossipManager: { lastAnnounceAt: Date.now() },
      beaconStatus: { registered: true, registrationTxid: 'tx123', endpoint: 'ws://self:8333', checkedAt: Date.now() }
    })
    const { beacon } = (await server.getStatus()).bridge
    assert.equal(beacon.registered, true)
    assert.equal(beacon.registrationTxid, 'tx123')
    assert.equal(beacon.onChainEndpoint, 'ws://self:8333')
    assert.equal(beacon.broadcasting, true)
    assert.equal(beacon.reach, 3)
  })

  it('is registered but NOT broadcasting when the last announce is stale', async () => {
    const server = new StatusServer({
      config: TEST_CONFIG,
      peerManager: mockPeerManager(2),
      gossipManager: { lastAnnounceAt: Date.now() - 5 * 60 * 1000 }, // 5 min ago, past the 2-cycle window
      beaconStatus: { registered: true }
    })
    const { beacon } = (await server.getStatus()).bridge
    assert.equal(beacon.registered, true)
    assert.equal(beacon.broadcasting, false)
  })

  it('is NOT broadcasting when there are no peers to announce to (reach 0)', async () => {
    const server = new StatusServer({
      config: TEST_CONFIG,
      peerManager: mockPeerManager(0),
      gossipManager: { lastAnnounceAt: Date.now() },
      beaconStatus: { registered: true }
    })
    const { beacon } = (await server.getStatus()).bridge
    assert.equal(beacon.broadcasting, false)
    assert.equal(beacon.reach, 0)
  })
})

// ── GossipManager broadcast-health tracking ─────────
describe('GossipManager broadcast health', () => {
  function gossipWith (pm) {
    const key = PrivateKey.fromRandom()
    return new GossipManager(pm, { privKey: key, pubkeyHex: key.toPublicKey().toString(), endpoint: 'ws://me:8333' })
  }

  it('records lastAnnounceAt and reach on each announce', () => {
    const pm = new EventEmitter()
    pm.peers = new Map()
    pm.broadcast = () => {}
    pm.connectedCount = () => 4
    const gossip = gossipWith(pm)
    assert.equal(gossip.lastAnnounceAt, null)
    gossip._broadcastAnnounce()
    assert.equal(typeof gossip.lastAnnounceAt, 'number')
    assert.equal(gossip.lastAnnounceReach, 4)
    gossip.stop()
  })

  it('falls back to peers.size when connectedCount is unavailable', () => {
    const pm = new EventEmitter()
    pm.peers = new Map([['a', {}], ['b', {}]])
    pm.broadcast = () => {}
    const gossip = gossipWith(pm)
    gossip._broadcastAnnounce()
    assert.equal(gossip.lastAnnounceReach, 2)
    gossip.stop()
  })
})
