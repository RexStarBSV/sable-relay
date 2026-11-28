import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { PassThrough } from 'node:stream'
import { StatusServer } from '../lib/status-server.js'
import { CapturedResponse } from '../lib/brc104-server.js'
import { configureUpstream, wocFetchTx } from '../lib/broadcast-core.js'

describe('combined build fixes', () => {
  it('M1: a BRC-104 signed request through the restricted listener stays anonymous and meets the gate', async () => {
    const s = new StatusServer({ config: { statusSecret: 's3cret', auth: { brc104: { enabled: false } } } })
    let gateCalls = 0
    s._paymentGate = async () => { gateCalls++; return { ok: false, status: 402, body: { error: 'pay' } } }
    s._brc104 = { precheck: async () => ({}), verifyRequest: async () => ({ identityKey: '02'.padEnd(66, 'a') }), signResponse: async () => ({}) }
    s._authPolicy.touch = () => {}
    for (const headers of [{ authorization: 'Bearer s3cret' }, { authorization: 'Bearer s3cret', 'x-bsv-auth-request-id': 'r' }]) {
      const req = new PassThrough()
      req.method = 'GET'; req.url = '/broadcast/price-nope'; req.headers = { host: 'x.onion', ...headers }
      req.socket = { remoteAddress: '127.0.0.1' }
      req.end()
      const res = new CapturedResponse(65536)
      gateCalls = 0
      await s.handleRestricted(req, res)
      assert.equal(gateCalls, 1, JSON.stringify(headers))
    }
  })
  it('S1: the raw-tx fetch for BEEF uses the provider route and the configured WoC base; refused when hidden without Tor', async () => {
    const s = new StatusServer({ config: {} })
    configureUpstream({ upstream: { network: 'main', wocBaseUrl: 'https://woc.example/v1/bsv/main' } })
    const seen = []
    s._fetchProvider = async (u) => { seen.push(u); return { ok: true, text: async () => ' ab ' } }
    assert.equal(await s._wocRawHex('cd'.repeat(32)), 'ab')
    assert.equal(seen[0], 'https://woc.example/v1/bsv/main/tx/' + 'cd'.repeat(32) + '/hex')
    const h = new StatusServer({ config: {} })
    h._hidePath = () => true
    await assert.rejects(h._wocRawHex('cd'.repeat(32)), /no Tor route/)
    configureUpstream({})
  })
  it('S2: stop() resets the process-wide fetch route', async () => {
    configureUpstream({})
    const s = new StatusServer({ config: {} })
    s._fetchProvider = async () => { throw new Error('provider route used') }
    await s.stop()
    const real = globalThis.fetch
    const seen = []
    globalThis.fetch = async (u) => { seen.push(u); return { ok: true, json: async () => ({}) } }
    try { await wocFetchTx('ab'.repeat(32)) } finally { globalThis.fetch = real }
    assert.equal(seen.length, 1)
  })
})
