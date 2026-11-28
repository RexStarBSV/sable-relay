import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { HeaderSource } from '../lib/header-source.js'
import { createTorTransport } from '../lib/socks-agent.js'
import { createDialPolicy } from '../lib/dial-policy.js'

const ok = (j) => ({ ok: true, status: 200, json: async () => j })
const bad = (s) => ({ ok: false, status: s, json: async () => ({}) })

function mk (o) {
  return new HeaderSource({ peerManager: {}, headerRelay: {}, chainTracker: { tip: null, checkpoint: { height: 0 } }, log: () => {}, ...o })
}

describe('header provider resilience', () => {
  it('first attempt succeeds: one call, no circuit tag', async () => {
    const calls = []
    const hs = mk({ providerBase: 'https://a/x', providerFetch: async (u, i) => { calls.push([u, i]); return ok({ blocks: 1 }) } })
    assert.deepEqual(await hs._getJson('/chain/info'), { blocks: 1 })
    assert.equal(calls.length, 1)
    assert.equal(calls[0][1].circuit, undefined)
  })

  it('403 on one circuit is fixed by a fresh circuit; tags vary; failure not counted', async () => {
    const tags = []
    const fetchFn = async (u, i) => { tags.push(i.circuit); return tags.length < 3 ? bad(403) : ok({ blocks: 5 }) }
    const hs = mk({ providerBase: 'https://a/x', providerFetch: fetchFn })
    assert.deepEqual(await hs._getJson('/chain/info'), { blocks: 5 })
    assert.equal(tags.length, 3)
    assert.equal(tags[0], undefined)
    assert.ok(tags[1] && tags[2] && tags[1] !== tags[2])
    // sticky: next call reuses the working circuit
    await hs._getJson('/chain/info')
    assert.equal(tags[3], tags[2])
  })

  it('pollProvider succeeds via retry without logging or counting an error', async () => {
    const logs = []
    let n = 0
    const hs = mk({ providerBase: 'https://a/x', log: (m) => logs.push(m), providerFetch: async () => (n++ === 0 ? bad(403) : ok({ blocks: 0 })) })
    await hs.pollProvider()
    assert.equal(hs.providerErrors, 0)
    assert.equal(logs.length, 0)
    assert.ok(hs.providerLastOkAt !== null)
  })

  it('all retries fail: throws, counts one error, logs once', async () => {
    const logs = []
    let n = 0
    const hs = mk({ providerBase: 'https://a/x', log: (m) => logs.push(m), providerFetch: async () => { n++; return bad(403) } })
    await hs.pollProvider()
    assert.equal(n, 3)
    assert.equal(hs.providerErrors, 1)
    assert.equal(logs.length, 1)
    assert.match(logs[0], /provider poll failed/)
  })

  it('rotates to a secondary base when the primary fails', async () => {
    const urls = []
    const hs = mk({ providerBase: 'https://a/x', providerBases: ['https://a/x', 'https://b/y'], providerFetch: async (u) => { urls.push(u); return u.startsWith('https://b') ? ok({ blocks: 9 }) : bad(503) } })
    assert.equal(hs.providerBases.length, 2)
    assert.deepEqual(await hs._getJson('/chain/info'), { blocks: 9 })
    assert.equal(urls.filter(u => u.startsWith('https://a')).length, 3)
    assert.equal(hs.activeProviderIndex, 1)
    assert.equal(hs.status().provider.configured, 2)
    assert.equal(hs.status().provider.active, 1)
  })

  it('providerBase only gives a single-element list', () => {
    const hs = mk({ providerBase: 'https://a/x/', providerFetch: async () => ok({}) })
    assert.deepEqual(hs.providerBases, ['https://a/x'])
    assert.equal(hs.providerBase, 'https://a/x')
  })

  it('socks agent: a circuit tag gives a distinct, uncached agent with distinct credentials', () => {
    const t = createTorTransport({ socks: '127.0.0.1:9050' })
    const base = t.agentFor('https://x.example/', 'fetch')
    assert.equal(t.agentFor('https://x.example/', 'fetch'), base)
    const a = t.agentFor('https://x.example/', 'fetch', 'one')
    const b = t.agentFor('https://x.example/', 'fetch', 'two')
    assert.notEqual(a, base); assert.notEqual(a, b)
    assert.notEqual(a._creds.user, b._creds.user)
    assert.notEqual(a._creds.user, base._creds.user)
  })

  it('all-Tor invariant: providerFetch is the Tor fetch and no clearnet path is taken', async () => {
    let torCalls = 0
    const transport = { torFetch: async (u, i) => { torCalls++; return bad(403) } }
    const dp = createDialPolicy({ socks: '127.0.0.1:9050', dial: 'all' }, { transport })
    const orig = transport.torFetch
    const origNative = globalThis.fetch
    globalThis.fetch = () => { throw new Error('clearnet fetch used') }
    try {
      const hs = mk({ providerBase: 'https://api.whatsonchain.com/v1/bsv/main', providerFetch: (u, i) => dp.torOnlyFetch(u, i) })
      await hs.pollProvider()
      assert.ok(torCalls >= 1)
    } finally { globalThis.fetch = origNative; dp.transport.torFetch = orig }
  })
})
