import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { PrivateKey } from '@bsv/sdk'
import { signHash } from '@relay-federation/common/crypto'
import { GossipManager } from '../lib/gossip.js'
import { GossipManager as UpstreamGossip } from './fixtures/upstream-gossip.js'
import { createHandshake } from '../lib/handshake.js'
import { createHandshake as upstreamHandshake } from './fixtures/upstream-handshake.js'
import { loadRegistry, saveRegistry } from '../lib/registry-store.js'
import { isPublicEndpoint } from '../lib/ip-diversity.js'

const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'
const CLEAR = 'ws://relay.example.org:8333'

function fakePm () {
  const pm = new EventEmitter()
  pm.peers = new Map()
  pm.sent = []
  pm.broadcast = function (msg) { this.sent.push(msg); return 1 }
  pm.connectedCount = () => 1
  return pm
}
function id () { const k = PrivateKey.fromRandom(); return { k, pub: k.toPublicKey().toString(), wif: k.toWif() } }

function announceFrom (gm) {
  gm._broadcastAnnounce()
  return gm.peerManager.sent.at(-1)
}

describe('hello with further endpoints', () => {
  it('createHello carries endpoints only when there are some, and upstream handleHello accepts both', () => {
    const a = id(); const b = id()
    const plain = createHandshake({ wif: a.wif, pubkeyHex: a.pub, endpoint: CLEAR })
    const multi = createHandshake({ wif: a.wif, pubkeyHex: a.pub, endpoint: CLEAR, endpoints: [ONION, CLEAR, 'junk'] })
    assert.equal('endpoints' in plain.createHello().message, false)
    const m = multi.createHello().message
    assert.deepEqual(m.endpoints, [ONION])
    const responder = upstreamHandshake({ wif: b.wif, pubkeyHex: b.pub, endpoint: CLEAR })
    assert.equal(responder.handleHello(plain.createHello().message, null).error, undefined)
    assert.equal(responder.handleHello(m, null).error, undefined)
  })
})

describe('announce with endpointsSig', () => {
  it('a fork announce verifies at a fork receiver, which keeps the alternates', () => {
    const a = id(); const b = id()
    const sender = new GossipManager(fakePm(), { privKey: a.k, pubkeyHex: a.pub, endpoint: CLEAR, endpoints: [ONION] })
    const msg = announceFrom(sender)
    assert.deepEqual(msg.endpoints, [ONION])
    assert.ok(msg.endpointsSig)
    const recv = new GossipManager(fakePm(), { privKey: b.k, pubkeyHex: b.pub, endpoint: CLEAR, endpointFilter: isPublicEndpoint })
    const found = []
    recv.on('peer:discovered', e => found.push(e))
    recv._onAnnounce('src', msg)
    assert.equal(found.length, 1)
    assert.deepEqual(found[0].endpoints, [ONION])
    assert.deepEqual(recv.getDirectory()[0].endpoints, [ONION])
    assert.equal(recv.peerManager.sent.length, 1, 'rebroadcast as received')
    assert.deepEqual(recv.peerManager.sent[0], msg)
  })

  it('a tampered list fails endpointsSig: alternates dropped, primary still counts', () => {
    const a = id(); const b = id()
    const msg = announceFrom(new GossipManager(fakePm(), { privKey: a.k, pubkeyHex: a.pub, endpoint: CLEAR, endpoints: [ONION] }))
    const evil = { ...msg, endpoints: ['ws://evil.example.net:8333'] }
    const recv = new GossipManager(fakePm(), { privKey: b.k, pubkeyHex: b.pub, endpoint: CLEAR })
    recv._onAnnounce('src', evil)
    const d = recv.getDirectory()
    assert.equal(d.length, 1)
    assert.equal(d[0].endpoint, CLEAR)
    assert.equal('endpoints' in d[0], false)
  })

  it('a list with no endpointsSig, or a sig from another key, is dropped', () => {
    const a = id(); const b = id(); const c = id()
    const msg = announceFrom(new GossipManager(fakePm(), { privKey: a.k, pubkeyHex: a.pub, endpoint: CLEAR, endpoints: [ONION] }))
    const noSig = { ...msg }; delete noSig.endpointsSig
    const recv = new GossipManager(fakePm(), { privKey: b.k, pubkeyHex: b.pub, endpoint: CLEAR })
    recv._onAnnounce('s1', noSig)
    assert.equal('endpoints' in recv.getDirectory()[0], false)
    const forged = { ...msg, endpointsSig: signHash(Buffer.from('x', 'utf8').toString('hex'), c.k) }
    const recv2 = new GossipManager(fakePm(), { privKey: b.k, pubkeyHex: b.pub, endpoint: CLEAR })
    recv2._onAnnounce('s1', forged)
    assert.equal('endpoints' in recv2.getDirectory()[0], false)
  })

  it('an unmodified receiver accepts the same message and re-broadcasts it whole', () => {
    const a = id(); const b = id()
    const msg = announceFrom(new GossipManager(fakePm(), { privKey: a.k, pubkeyHex: a.pub, endpoint: CLEAR, endpoints: [ONION] }))
    const up = new UpstreamGossip(fakePm(), { privKey: b.k, pubkeyHex: b.pub, endpoint: CLEAR })
    const found = []
    up.on('peer:discovered', e => found.push(e))
    up._onAnnounce('src', msg)
    assert.equal(found.length, 1)
    assert.equal(found[0].endpoint, CLEAR)
    assert.equal(up.peerManager.sent[0].endpointsSig, msg.endpointsSig, 'upstream forwards the optional fields untouched')
  })

  it('a bridge with no further endpoints sends the same announce as before (no new fields)', () => {
    const a = id()
    const msg = announceFrom(new GossipManager(fakePm(), { privKey: a.k, pubkeyHex: a.pub, endpoint: CLEAR }))
    assert.deepEqual(Object.keys(msg).sort(), ['endpoint', 'meshId', 'pubkeyHex', 'signature', 'timestamp', 'type'])
  })

  it('a leaf sends no announce at all', () => {
    const a = id()
    const pm = fakePm()
    new GossipManager(pm, { privKey: a.k, pubkeyHex: a.pub, endpoint: 'ws://0.0.0.0:0', announce: false }).start()
    assert.equal(pm.sent.length, 0)
  })

  it('alternates in an unsigned relayed peers list are not trusted', () => {
    const b = id(); const a = id()
    const recv = new GossipManager(fakePm(), { privKey: b.k, pubkeyHex: b.pub, endpoint: CLEAR })
    recv._onPeers('src', { type: 'peers', peers: [{ pubkeyHex: a.pub, endpoint: CLEAR, endpoints: ['ws://evil.example.net:8333'] }] })
    assert.equal('endpoints' in recv.getDirectory()[0], false)
  })

  it('a completed handshake updates the directory with the peer alternates and broadcasts the change', () => {
    const b = id(); const a = id()
    const pm = fakePm()
    const recv = new GossipManager(pm, { privKey: b.k, pubkeyHex: b.pub, endpoint: CLEAR })
    assert.equal(recv.updatePeerEndpoint({ pubkeyHex: a.pub, endpoint: CLEAR, endpoints: [ONION] }), true)
    assert.deepEqual(recv.getDirectory()[0].endpoints, [ONION])
    assert.equal(recv.updatePeerEndpoint({ pubkeyHex: a.pub, endpoint: CLEAR, endpoints: [ONION] }), false)
    // no information about alternates: keep what we had
    assert.equal(recv.updatePeerEndpoint({ pubkeyHex: a.pub, endpoint: CLEAR }), false)
    assert.deepEqual(recv.getDirectory()[0].endpoints, [ONION])
  })
})

describe('registry store keeps alternates', () => {
  it('round trip, and a file from before still loads', () => {
    const dir = mkdtempSync(join(tmpdir(), 'rs-'))
    try {
      const path = join(dir, 'registry.json')
      saveRegistry(path, ['aa'], [{ pubkeyHex: 'aa', endpoint: CLEAR, endpoints: [ONION, 'junk'] }, { pubkeyHex: 'bb', endpoint: CLEAR }])
      const r = loadRegistry(path)
      assert.deepEqual(r.peers[0].endpoints, [ONION])
      assert.equal('endpoints' in r.peers[1], false)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })
})
