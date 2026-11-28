import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { resolveLeafMode } from '../lib/personal-mode.js'
import { TxRelay } from '../lib/tx-relay.js'
import { feedP2PTxs } from '../lib/p2p-mesh-feed.js'

const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'
const ALLTOR = { dial: 'all', socks: '127.0.0.1:9050' }

function rig (relayToMesh) {
  const sent = []
  const pm = Object.assign(new EventEmitter(), { broadcast: (m) => { sent.push(m); return 1 }, peers: new Map(), connectedCount: () => 0 })
  const relay = new TxRelay(pm, {})
  const bsv = new EventEmitter()
  feedP2PTxs(bsv, relay, { relayToMesh })
  return { sent, relay, bsv }
}

describe('M3: P2P-received transactions and the mesh', () => {
  it('onion-only: the default is not to forward them', () => {
    assert.equal(resolveLeafMode({ endpoint: ONION, tor: ALLTOR }).p2pRelayToMesh, false)
  })
  it('onion-only: p2p.relayToMesh true turns it back on', () => {
    assert.equal(resolveLeafMode({ endpoint: ONION, tor: ALLTOR, p2p: { relayToMesh: true } }).p2pRelayToMesh, true)
  })
  it('a clearnet bridge keeps forwarding (upstream behaviour); an explicit false is honoured', () => {
    assert.equal(resolveLeafMode({ endpoint: 'wss://relay.example.org:8333' }).p2pRelayToMesh, true)
    assert.equal(resolveLeafMode({ endpoint: 'wss://relay.example.org:8333', p2p: { relayToMesh: false } }).p2pRelayToMesh, false)
  })
  it('with forwarding off no tx_announce reaches mesh peers, but the tx is still kept and announced locally', () => {
    const { sent, relay, bsv } = rig(false)
    let seenNew = 0
    relay.on('tx:new', () => { seenNew++ })
    bsv.emit('tx', { txid: 'aa'.repeat(32), rawHex: '00' })
    assert.equal(sent.length, 0)
    assert.equal(seenNew, 1, 'address watcher still sees it')
    assert.equal(relay.seen.has('aa'.repeat(32)), false, 'not marked seen: a mesh peer cannot probe it (R2-M1)')
    assert.ok(relay.localOnly.has('aa'.repeat(32)))
  })
  it('with forwarding on a tx_announce goes to mesh peers as before', () => {
    const { sent, bsv } = rig(true)
    bsv.emit('tx', { txid: 'bb'.repeat(32), rawHex: '00' })
    assert.equal(sent.length, 1)
    assert.equal(sent[0].type, 'tx_announce')
    assert.equal(sent[0].origin, 'p2p-relay')
  })
})
