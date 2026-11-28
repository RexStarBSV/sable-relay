import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { readFileSync } from 'node:fs'
import { PrivateKey } from '@bsv/sdk'
import { GossipManager } from '../lib/gossip.js'
import { HeaderRelay } from '../lib/header-relay.js'
import { PeerManager } from '../lib/peer-manager.js'
import { resolveLeafMode } from '../lib/personal-mode.js'

function fakePm () {
  const pm = new EventEmitter()
  pm.peers = new Map()
  pm.broadcast = () => 0
  return pm
}
function makeGossip (pm) {
  const key = PrivateKey.fromRandom()
  return new GossipManager(pm, { privKey: key, pubkeyHex: key.toPublicKey().toString(), endpoint: 'ws://me:8333', peersIntervalMs: 0 })
}
const peersMsg = (pk, endpoint) => ({ type: 'peers', peers: [{ pubkeyHex: pk, endpoint }] })

describe('R1 header_request / header_announce bounds', () => {
  function relay () {
    const pm = fakePm()
    const sent = []
    pm.peers.set('p', { send: m => sent.push(m) })
    const hr = new HeaderRelay(pm)
    hr.addHeaders(Array.from({ length: 5 }, (_, h) => ({ height: h, hash: (h + 1).toString(16).padStart(64, '0'), prevHash: h.toString(16).padStart(64, '0') })))
    return { hr, sent }
  }
  it('fromHeight=-1e300 returns promptly and serves from 0', () => {
    const { hr, sent } = relay()
    const t = Date.now()
    hr._onHeaderRequest('p', { fromHeight: -1e300 })
    assert.ok(Date.now() - t < 1000)
    assert.equal(sent[0].headers.length, 5)
  })
  it('non-integer, NaN and beyond-tip fromHeight are ignored', () => {
    const { hr, sent } = relay()
    for (const v of [NaN, 1.5, 'x', undefined, 99]) hr._onHeaderRequest('p', { fromHeight: v })
    assert.equal(sent.length, 0)
  })
  it('a normal fromHeight serves', () => {
    const { hr, sent } = relay()
    hr._onHeaderRequest('p', { fromHeight: 3 })
    assert.equal(sent[0].headers.length, 2)
  })
  it('header_announce with a non-integer height is dropped', () => {
    const { hr, sent } = relay()
    let behind = false
    hr.on('header:behind', () => { behind = true })
    hr._onHeaderAnnounce('p', { height: 'NaN' })
    hr._onHeaderAnnounce('p', { height: 1e9 + 0.5 })
    assert.equal(behind, false)
    assert.equal(sent.length, 0)
  })
})

describe('R5-A unsigned peers list vs pinned endpoint', () => {
  it('cannot remap a pinned key; an unpinned key still updates', () => {
    const pm = fakePm()
    const g = makeGossip(pm)
    g._pin('pinned', ['ws://real:8333'])
    g._directory.set('pinned', { pubkeyHex: 'pinned', endpoint: 'ws://real:8333', meshId: 'm', lastSeen: 1 })
    g._directory.set('free', { pubkeyHex: 'free', endpoint: 'ws://old:8333', meshId: 'm', lastSeen: 1 })
    g._onPeers('s', { type: 'peers', peers: [
      { pubkeyHex: 'pinned', endpoint: 'ws://evil:8333' },
      { pubkeyHex: 'free', endpoint: 'ws://new:8333' }
    ] })
    assert.equal(g._directory.get('pinned').endpoint, 'ws://real:8333')
    assert.equal(g._directory.get('free').endpoint, 'ws://new:8333')
    g.stop()
  })
  it('a pinned key may still be refreshed with its pinned endpoint', () => {
    const pm = fakePm()
    const g = makeGossip(pm)
    g._pin('pinned', ['ws://real:8333'])
    g._onPeers('s', peersMsg('pinned', 'ws://real:8333'))
    assert.equal(g._directory.get('pinned').endpoint, 'ws://real:8333')
    g.stop()
  })
})

describe('R5-B unexpected pubkey on a non-seed dial', () => {
  const src = readFileSync(new URL('../cli.js', import.meta.url), 'utf8')
  it('non-seed mismatch destroys the conn before any re-key; re-key is seed-only', () => {
    const i = src.indexOf('if (result.peerPubkey !== conn.pubkeyHex) {')
    assert.ok(i > 0)
    const block = src.slice(i, i + 450)
    const guard = block.indexOf('if (!conn.isSeed)')
    const destroy = block.indexOf('conn.destroy()')
    const rekey = block.indexOf('conn.pubkeyHex = result.peerPubkey')
    assert.ok(guard >= 0 && destroy > guard && rekey > destroy)
    assert.match(block.slice(guard, rekey), /return/)
  })
})

describe('R8-code loopback bind default', () => {
  it('leaf and allTor default to 127.0.0.1; explicit settings override; plain stays 0.0.0.0', () => {
    for (const cfg of [{ leafMode: true }, { allTor: true }]) {
      const m = resolveLeafMode(cfg)
      assert.equal(m.listenHost, '127.0.0.1')
      assert.equal(m.statusBindAddress, '127.0.0.1')
    }
    const o = resolveLeafMode({ leafMode: true, host: '10.0.0.5', statusBindAddress: '10.0.0.6' })
    assert.equal(o.listenHost, '10.0.0.5')
    assert.equal(o.statusBindAddress, '10.0.0.6')
    const plain = resolveLeafMode({ endpoint: 'ws://relay.example.org:8333' })
    assert.equal(plain.listenHost, '0.0.0.0')
  })
})

describe('R4 auth before processing', () => {
  it('un-accepted messages are not emitted; accepted are', () => {
    const pm = new PeerManager()
    const conn = new EventEmitter()
    conn.pubkeyHex = 'pk'
    conn.accepted = false
    pm._attachPeerEvents(conn)
    const got = []
    pm.on('peer:message', e => got.push(e.message.type))
    for (const type of ['tx', 'header_announce', 'peers', 'headers']) conn.emit('message', { type })
    assert.deepEqual(got, [], 'a conn that has not passed an accepted handshake is starved')
    conn.accepted = true
    for (const type of ['tx', 'header_announce', 'peers']) conn.emit('message', { type })
    assert.deepEqual(got, ['tx', 'header_announce', 'peers'], 'an accepted conn relays messages')
  })

  it('a legacy-accepted peer (accepted, not authenticated) still relays messages', () => {
    // The regression this guards: R4 must gate on `accepted`, not `authenticated`, or a legacy
    // no-crypto peer (accepted but never authenticated) would be silently starved.
    const pm = new PeerManager()
    const conn = new EventEmitter()
    conn.pubkeyHex = 'legacy'
    conn.accepted = true
    conn.authenticated = false
    pm._attachPeerEvents(conn)
    const got = []
    pm.on('peer:message', e => got.push(e.message.type))
    for (const type of ['tx', 'headers']) conn.emit('message', { type })
    assert.deepEqual(got, ['tx', 'headers'])
  })
})
