import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { TxRelay } from '../lib/tx-relay.js'
import { feedP2PTxs } from '../lib/p2p-mesh-feed.js'

function setup () {
  const sent = []
  const att = { sent: [], send (m) { this.sent.push(m) } }
  const pm = Object.assign(new EventEmitter(), { broadcast: (m) => { sent.push(m); return 1 }, peers: new Map([['att', att]]) })
  const relay = new TxRelay(pm, {})
  const bsv = new EventEmitter()
  feedP2PTxs(bsv, relay, { relayToMesh: false })
  return { sent, att, pm, relay, bsv }
}
const X = 'ab'.repeat(32)
const Y = 'cd'.repeat(32)

describe('R2-M1: P2P-origin txs with relayToMesh off are invisible to mesh peers', () => {
  it('no announce, not in seen', () => {
    const { sent, relay, bsv } = setup()
    bsv.emit('tx', { txid: X, rawHex: '0100' })
    assert.equal(sent.length, 0)
    assert.equal(relay.seen.has(X), false)
  })
  it('local listeners still get tx:new', () => {
    const { relay, bsv } = setup()
    let got = 0
    relay.on('tx:new', () => got++)
    bsv.emit('tx', { txid: X, rawHex: '0100' })
    bsv.emit('tx', { txid: X, rawHex: '0100' })
    assert.equal(got, 1)
  })
  it('tx_request is refused like an unknown tx', () => {
    const { att, pm, bsv } = setup()
    bsv.emit('tx', { txid: X, rawHex: '0100' })
    pm.emit('peer:message', { pubkeyHex: 'att', message: { type: 'tx_request', txid: X } })
    assert.equal(att.sent.length, 0)
  })
  it('an announce of such a txid is requested exactly like an unseen one', () => {
    const { att, pm, bsv } = setup()
    bsv.emit('tx', { txid: X, rawHex: '0100' })
    pm.emit('peer:message', { pubkeyHex: 'att', message: { type: 'tx_announce', txid: X, origin: 'broadcast' } })
    pm.emit('peer:message', { pubkeyHex: 'att', message: { type: 'tx_announce', txid: Y, origin: 'broadcast' } })
    assert.ok(att.sent.some(m => m.type === 'tx_request' && m.txid === X))
    assert.ok(att.sent.some(m => m.type === 'tx_request' && m.txid === Y))
  })
})
