import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { runBroadcastWaterfall, mapTxStatus } from '../lib/broadcast-core.js'

const realFetch = globalThis.fetch
const origError = console.error
afterEach(() => { globalThis.fetch = realFetch; console.error = origError })

describe('broadcast-core', () => {
  it('mapTxStatus follows the design table', () => {
    assert.equal(mapTxStatus({ source: 'p2p' }), 'SENT_TO_NETWORK')
    assert.equal(mapTxStatus({ source: 'arc', arcStatus: 'SEEN_ON_NETWORK' }), 'SEEN_ON_NETWORK')
    assert.equal(mapTxStatus({ source: 'arc', arcStatus: 'ACCEPTED_BY_NETWORK' }), 'ACCEPTED_BY_NETWORK')
    assert.equal(mapTxStatus({ source: 'woc' }), 'ACCEPTED_BY_NETWORK')
    assert.equal(mapTxStatus({ source: 'p2p' }, { seenOnNetwork: true }), 'SEEN_ON_NETWORK')
    assert.equal(mapTxStatus({ source: 'p2p' }, { mined: true, seenOnNetwork: true }), 'MINED')
    assert.equal(mapTxStatus({ source: null }), null)
  })

  it('hands the upstream ARC the caller-supplied bytes and content type', async () => {
    console.error = () => {}
    let seen
    globalThis.fetch = async (url, opts) => {
      if (String(url).includes('arc.gorillapool.io')) {
        seen = opts
        return { ok: true, status: 200, json: async () => ({ txStatus: 'ACCEPTED_BY_NETWORK' }) }
      }
      throw new Error('no network in tests')
    }
    const upstreamBody = Buffer.from('0000000000ef', 'hex')
    const r = await runBroadcastWaterfall({ txRelay: null, bsvNodeClient: null }, {
      txid: 'aa'.repeat(32), rawHex: '0100', upstreamBody, upstreamContentType: 'application/octet-stream'
    })
    assert.equal(r.source, 'arc')
    assert.equal(r.arcStatus, 'ACCEPTED_BY_NETWORK')
    assert.ok(seen.body.equals(upstreamBody))
  })

  it('reports no acceptance when nothing takes the transaction', async () => {
    console.error = () => {}
    globalThis.fetch = async () => { throw new Error('offline') }
    const r = await runBroadcastWaterfall({ txRelay: null, bsvNodeClient: null }, { txid: 'bb'.repeat(32), rawHex: '0100' })
    assert.equal(r.confirmed, false)
    assert.equal(r.source, null)
  })
})
