import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { PrivateKey } from '@bsv/sdk'
import { signHash } from '@relay-federation/common/crypto'
import { GossipManager } from '../lib/gossip.js'

function fakePeerManager () {
  const pm = new EventEmitter()
  pm.peers = new Map()
  pm.broadcast = function (msg, exclude) {
    let sent = 0
    for (const [pk, conn] of this.peers) {
      if (pk === exclude) continue
      conn._sent.push(msg); sent++
    }
    return sent
  }
  return pm
}
function fakeConn () { return { _sent: [], connected: true, send (m) { this._sent.push(m) } } }

function makeGossip (pm, opts = {}) {
  const key = PrivateKey.fromRandom()
  return new GossipManager(pm, { privKey: key, pubkeyHex: key.toPublicKey().toString(), endpoint: 'ws://me:8333', ...opts })
}
function peersMsg (n, prefix = 'pk') {
  return { type: 'peers', peers: Array.from({ length: n }, (_, i) => ({ pubkeyHex: prefix + i, endpoint: `ws://h${i}:8333` })) }
}
function buildAnnounce (privKey, endpoint, ts) {
  const pubkeyHex = privKey.toPublicKey().toString()
  const meshId = '70016'
  const payload = `${pubkeyHex}:${endpoint}:${meshId}:${ts}`
  const sig = signHash(Buffer.from(payload, 'utf8').toString('hex'), privKey)
  return { type: 'announce', pubkeyHex, endpoint, meshId, timestamp: ts, signature: sig }
}

describe('gossip hardening', () => {
  let gossip
  afterEach(() => { if (gossip) gossip.stop() })

  it('#2 caps inbound peers list length', () => {
    const pm = fakePeerManager()
    gossip = makeGossip(pm, { maxInboundPeers: 3, peersIntervalMs: 0 })
    pm.emit('peer:message', { pubkeyHex: 'sender', message: peersMsg(10) })
    assert.equal(gossip.directorySize(), 3)
  })

  it('#4 rate-limits inbound peers per sender', () => {
    const pm = fakePeerManager()
    gossip = makeGossip(pm, { peersIntervalMs: 10000, maxInboundPeers: 100 })
    pm.emit('peer:message', { pubkeyHex: 'sender', message: peersMsg(1, 'a') })
    assert.equal(gossip.directorySize(), 1)
    pm.emit('peer:message', { pubkeyHex: 'sender', message: peersMsg(1, 'b') }) // same sender, within interval
    assert.equal(gossip.directorySize(), 1, 'second list from same sender dropped')
  })

  it('#3 evicts the directory down to maxDirectory (oldest-first)', () => {
    const pm = fakePeerManager()
    gossip = makeGossip(pm, { maxDirectory: 5, maxInboundPeers: 100, peersIntervalMs: 0 })
    pm.emit('peer:message', { pubkeyHex: 'sender', message: peersMsg(12) })
    assert.equal(gossip.directorySize(), 5)
  })

  it('#6 endpoint filter keeps junk endpoints out of the directory', () => {
    const pm = fakePeerManager()
    gossip = makeGossip(pm, { endpointFilter: (e) => !e.includes('bad'), peersIntervalMs: 0 })
    pm.emit('peer:message', { pubkeyHex: 'sender', message: { type: 'peers', peers: [
      { pubkeyHex: 'good', endpoint: 'ws://ok:8333' },
      { pubkeyHex: 'evil', endpoint: 'ws://bad:8333' }
    ] } })
    assert.equal(gossip.directorySize(), 1)
  })

  it('#6 a bad-endpoint announce is neither admitted nor re-broadcast; a good one is', () => {
    const pm = fakePeerManager()
    const peer = fakeConn(); pm.peers.set('peerX', peer)
    gossip = makeGossip(pm, { endpointFilter: (e) => !e.includes('victim') })
    const origin = PrivateKey.fromRandom()

    pm.emit('peer:message', { pubkeyHex: 'src', message: buildAnnounce(origin, 'ws://victim:8333', Date.now()) })
    assert.equal(gossip.directorySize(), 0, 'victim-endpoint announce not admitted')
    assert.equal(peer._sent.length, 0, 'victim-endpoint announce not re-broadcast')

    pm.emit('peer:message', { pubkeyHex: 'src', message: buildAnnounce(origin, 'ws://good:8333', Date.now() + 1000) })
    assert.equal(gossip.directorySize(), 1, 'good announce admitted (budget not burned by the bad one)')
    assert.equal(peer._sent.length, 1, 'good announce re-broadcast')
  })
})
