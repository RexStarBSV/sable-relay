import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { anonymousStatus } from '../lib/anonymous-view.js'
import { configureFetch, wocFetchTx, configureUpstream } from '../lib/broadcast-core.js'
import { StatusServer } from '../lib/status-server.js'

describe('endpoints + BRC merge', () => {
  it('the anonymous /status view never carries the upstream or brc fields', () => {
    const out = anonymousStatus({ bridge: { version: '1', upstream: { arcBaseUrl: 'x' }, brc: { payments: ['x402'] }, domains: ['d'] }, peers: { connected: 1, list: [1] } })
    assert.equal(out.bridge.upstream, undefined)
    assert.equal(out.bridge.brc, undefined)
    assert.equal(out.bridge.domains, undefined)
  })
  it('upstream ARC/WoC calls go through the configured provider route', async () => {
    configureUpstream({ upstream: { network: 'main' } })
    const seen = []
    configureFetch(async (u) => { seen.push(u); return { ok: true, json: async () => ({ txid: 't' }) } })
    try { await wocFetchTx('ab'.repeat(32)) } finally { configureFetch(null) }
    assert.equal(seen.length, 1)
    assert.match(seen[0], /whatsonchain/)
  })
  it('a hidden-origin path gets no P2P node and no clear mesh relay in the broadcast context', () => {
    const s = Object.create(StatusServer.prototype)
    s._txRelay = { id: 'relay' }; s._bsvNodeClient = { id: 'node' }
    s._hidePath = () => true; s._meshRelayUnsafe = () => true
    assert.deepEqual(s._broadcastCtx(), { txRelay: null, bsvNodeClient: null })
    s._hidePath = () => false; s._meshRelayUnsafe = () => false
    assert.deepEqual(s._broadcastCtx(), { txRelay: s._txRelay, bsvNodeClient: s._bsvNodeClient })
  })
})
