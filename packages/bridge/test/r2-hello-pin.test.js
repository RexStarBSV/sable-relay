import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { PrivateKey } from '@bsv/sdk'
import { GossipManager } from '../lib/gossip.js'

function fakePm () {
  const pm = new EventEmitter()
  pm.peers = new Map(); pm.sent = []
  pm.broadcast = function (msg) { this.sent.push(msg); return 1 }
  pm.connectedCount = () => 1
  return pm
}
const id = () => { const k = PrivateKey.fromRandom(); return { k, pub: k.toPublicKey().toString() } }
const GOOD = 'wss://good.example.org:8333'
const EVIL = 'wss://evil.example.net:8333'

describe('S6: a hello endpoint cannot replace a signed or registry endpoint', () => {
  it('signed announce endpoint stays', () => {
    const a = id(); const b = id()
    const sender = new GossipManager(fakePm(), { privKey: a.k, pubkeyHex: a.pub, endpoint: GOOD })
    sender._broadcastAnnounce()
    const ann = sender.peerManager.sent.at(-1)
    const recv = new GossipManager(fakePm(), { privKey: b.k, pubkeyHex: b.pub, endpoint: GOOD })
    recv._onAnnounce('src', ann)
    assert.equal(recv.updatePeerEndpoint({ pubkeyHex: a.pub, endpoint: EVIL }), false)
    assert.equal(recv.getDirectory().find(e => e.pubkeyHex === a.pub).endpoint, GOOD)
  })
  it('registry/seed endpoint stays; an unvouched key still takes the hello endpoint', () => {
    const a = id(); const c = id(); const b = id()
    const recv = new GossipManager(fakePm(), { privKey: b.k, pubkeyHex: b.pub, endpoint: GOOD })
    recv.addSeed({ pubkeyHex: a.pub, endpoint: GOOD })
    assert.equal(recv.updatePeerEndpoint({ pubkeyHex: a.pub, endpoint: EVIL }), false)
    assert.equal(recv.getDirectory().find(e => e.pubkeyHex === a.pub).endpoint, GOOD)
    assert.equal(recv.updatePeerEndpoint({ pubkeyHex: c.pub, endpoint: EVIL }), true)
  })
})
