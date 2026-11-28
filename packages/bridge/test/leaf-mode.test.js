import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { resolveLeafMode, LEAF_ENDPOINT } from '../lib/personal-mode.js'
import { GossipManager } from '../lib/gossip.js'
import { StatusServer } from '../lib/status-server.js'
import { isPublicEndpoint } from '../lib/ip-diversity.js'
import { createHandshake } from '../lib/handshake.js'
import { PrivateKey } from '@bsv/sdk'

const EP = 'ws://relay.example.org:8333' // stands in for an operator endpoint

describe('leaf mode (config.leafMode)', () => {
  it('is off by default and changes nothing', () => {
    const m = resolveLeafMode({ endpoint: EP })
    assert.equal(m.leaf, false)
    assert.equal(m.advertisedEndpoint, EP)
    assert.equal(m.statusEndpoint, EP)
    assert.equal(m.startGossipListener, undefined, 'PeerManager keeps its default (listener on)')
    assert.equal(m.p2pInbound, true)
    assert.equal(m.lookupPublicIp, true)
    assert.equal(m.announce, true)
  })

  it('keeps an explicit startGossipListener when off', () => {
    assert.equal(resolveLeafMode({ endpoint: EP, startGossipListener: false }).startGossipListener, false)
  })

  it('when on: no listeners, no IP lookup, no announce, no endpoint shown', () => {
    const m = resolveLeafMode({ endpoint: EP, leafMode: true })
    assert.equal(m.leaf, true)
    assert.equal(m.advertisedEndpoint, LEAF_ENDPOINT)
    assert.equal(m.statusEndpoint, null)
    assert.equal(m.startGossipListener, false)
    assert.equal(m.p2pInbound, false)
    assert.equal(m.lookupPublicIp, false)
    assert.equal(m.announce, false)
  })

  it('only a strict true turns it on', () => {
    assert.equal(resolveLeafMode({ endpoint: EP, leafMode: 'yes' }).leaf, false)
    assert.equal(resolveLeafMode({ endpoint: EP, leafMode: 1 }).leaf, false)
  })

  it('the placeholder satisfies a peer hello check yet no peer will dial or re-gossip it', () => {
    assert.equal(isPublicEndpoint(LEAF_ENDPOINT), false, ' filter on peers drops it')
    const key = PrivateKey.fromRandom()
    const leaf = createHandshake({ wif: key.toWif(), pubkeyHex: key.toPublicKey().toString(), endpoint: LEAF_ENDPOINT })
    const other = PrivateKey.fromRandom()
    const responder = createHandshake({ wif: other.toWif(), pubkeyHex: other.toPublicKey().toString(), endpoint: EP })
    const { message } = leaf.createHello()
    assert.equal(message.endpoint, LEAF_ENDPOINT)
    const res = responder.handleHello(message, null)
    assert.equal(res.error, undefined, 'an unmodified peer accepts the leaf hello')
  })

  it('a leaf gossip manager never announces its endpoint', () => {
    const sent = []
    const pm = Object.assign(new EventEmitter(), { peers: new Map(), broadcast: (m) => { sent.push(m); return 1 }, connectedCount: () => 1 })
    const key = PrivateKey.fromRandom()
    const g = new GossipManager(pm, { privKey: key, pubkeyHex: key.toPublicKey().toString(), endpoint: LEAF_ENDPOINT, announce: false })
    g.start()
    g.stop()
    assert.equal(sent.filter(m => m.type === 'announce').length, 0)
    assert.equal(g.lastAnnounceAt, null)
  })

  it('a normal gossip manager still announces', () => {
    const sent = []
    const pm = Object.assign(new EventEmitter(), { peers: new Map(), broadcast: (m) => { sent.push(m); return 1 }, connectedCount: () => 1 })
    const key = PrivateKey.fromRandom()
    const g = new GossipManager(pm, { privKey: key, pubkeyHex: key.toPublicKey().toString(), endpoint: EP })
    g.start()
    g.stop()
    assert.equal(sent.filter(m => m.type === 'announce').length, 1)
  })

  it('the status server shows the advertised endpoint, null for a leaf, config.endpoint by default', () => {
    assert.equal(new StatusServer({ config: { endpoint: EP } })._endpoint, EP)
    assert.equal(new StatusServer({ config: { endpoint: EP }, advertisedEndpoint: null })._endpoint, null)
  })
})

// --- merged leaf mode: placeholder, automatic fallback, P2P options ---
import { isUsableEndpoint } from '../lib/personal-mode.js'
import { LEAF_PLACEHOLDER } from '../lib/endpoint-util.js'
import { probeEndpoint } from '../lib/endpoint-probe.js'
import dns from 'node:dns'

const ONION_HOST = 'lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion'

describe('leaf placeholder', () => {
  it('is the one constant, shared by personal-mode and endpoint-util', () => {
    assert.equal(LEAF_ENDPOINT, LEAF_PLACEHOLDER)
    assert.equal(LEAF_PLACEHOLDER, 'ws://0.0.0.0:0')
  })
  it('an unmodified peer accepts it, and probing it never touches DNS and fails at once', async () => {
    const orig = dns.lookup
    let lookups = 0
    dns.lookup = (...a) => { lookups++; return orig(...a) }
    try {
      assert.equal(await probeEndpoint(LEAF_PLACEHOLDER, 2000), false)
    } finally { dns.lookup = orig }
    assert.equal(lookups, 0)
  })
  it('fork directories refuse both placeholder forms', () => {
    assert.equal(isPublicEndpoint('ws://0.0.0.0:0'), false)
    assert.equal(isPublicEndpoint('ws://leaf.invalid:8333'), false)
  })
})

describe('automatic leaf fallback', () => {
  it('starts as a leaf when the endpoint is missing, the init template, loopback or private', () => {
    for (const endpoint of [undefined, 'ws://your-bridge-ip:8333', 'wss://your-bridge.example.com:8333', 'ws://127.0.0.1:8333', 'ws://192.168.1.5:8333', 'ws://localhost:8333']) {
      const m = resolveLeafMode({ endpoint })
      assert.equal(m.leaf, true, String(endpoint))
      assert.equal(m.auto, true)
      assert.equal(m.advertisedEndpoint, LEAF_ENDPOINT)
    }
  })
  it('leafMode: false turns the fallback off, and a real endpoint is never a leaf', () => {
    assert.equal(resolveLeafMode({ endpoint: undefined, leafMode: false }).leaf, false)
    assert.equal(resolveLeafMode({ endpoint: EP }).leaf, false)
    assert.equal(isUsableEndpoint(EP), true)
    assert.equal(isUsableEndpoint('ws://your-bridge-ip:8333'), false)
  })
  it('an onion hostname file counts as a usable endpoint', () => {
    const m = resolveLeafMode({ onion: { hostnameFile: '/x/hostname' } }, { readFile: () => ONION_HOST })
    assert.equal(m.leaf, false)
    assert.equal(m.advertisedEndpoint, `ws://${ONION_HOST}:8333`)
    assert.equal(m.onionOnly, true)
  })
})

describe('BSV P2P options', () => {
  it('default for a normal bridge is unchanged: inbound on, port 8333, address advertised', () => {
    const m = resolveLeafMode({ endpoint: EP })
    assert.equal(m.p2pInbound, true)
    assert.equal(m.p2pListenPort, 8333)
    assert.equal(m.lookupPublicIp, true)
  })
  it('onion-only turns inbound and the address lookup off; the keys override', () => {
    const io = { readFile: () => ONION_HOST }
    const m = resolveLeafMode({ onion: { hostnameFile: '/x' } }, io)
    assert.equal(m.p2pInbound, false)
    assert.equal(m.lookupPublicIp, false)
    const o = resolveLeafMode({ onion: { hostnameFile: '/x' }, p2p: { inbound: true, advertiseIp: true, listenPort: 8334 } }, io)
    assert.equal(o.p2pInbound, true)
    assert.equal(o.lookupPublicIp, true)
    assert.equal(o.p2pListenPort, 8334)
    const c = resolveLeafMode({ endpoint: EP, p2p: { inbound: false, advertiseIp: false } })
    assert.equal(c.p2pInbound, false)
    assert.equal(c.lookupPublicIp, false)
  })
  it('a leaf has no P2P inbound whatever p2p says', () => {
    const m = resolveLeafMode({ endpoint: EP, leafMode: true, p2p: { inbound: true, advertiseIp: true } })
    assert.equal(m.p2pInbound, false)
    assert.equal(m.lookupPublicIp, false)
  })
})

describe('origin-hiding defaults', () => {
  const io = { readFile: () => ONION_HOST }
  it('an onion plus a VPS endpoint (variant B) or a trusted front turns P2P inbound and the IP lookup off', () => {
    const b = resolveLeafMode({ endpoint: EP, endpoints: [`ws://${ONION_HOST}:8333`] })
    assert.equal(b.onionOnly, false)
    assert.equal(b.hidesOrigin, true)
    assert.equal(b.p2pInbound, false)
    assert.equal(b.lookupPublicIp, false)
    const f = resolveLeafMode({ endpoint: EP, trustedInboundSources: ['10.9.0.1'] })
    assert.equal(f.p2pInbound, false)
    assert.equal(f.lookupPublicIp, false)
    const o = resolveLeafMode({ endpoint: EP, endpoints: [`ws://${ONION_HOST}:8333`], p2p: { inbound: true, advertiseIp: true } })
    assert.equal(o.p2pInbound, true)
    assert.equal(o.lookupPublicIp, true)
  })
  it('onion-only listens on loopback by default; host and statusBindAddress override; others keep 0.0.0.0', () => {
    const m = resolveLeafMode({ onion: { hostnameFile: '/x' } }, io)
    assert.equal(m.listenHost, '127.0.0.1')
    assert.equal(m.statusBindAddress, '127.0.0.1')
    const o = resolveLeafMode({ onion: { hostnameFile: '/x' }, host: '10.0.0.5', statusBindAddress: '10.0.0.5' }, io)
    assert.equal(o.listenHost, '10.0.0.5')
    assert.equal(o.statusBindAddress, '10.0.0.5')
    const n = resolveLeafMode({ endpoint: EP })
    assert.equal(n.listenHost, '0.0.0.0')
    assert.equal(n.statusBindAddress, '0.0.0.0')
  })
})
