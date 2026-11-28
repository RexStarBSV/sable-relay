import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { getProvider, checkPeerDiversity, isPublicEndpoint } from '../lib/ip-diversity.js'

describe('getProvider', () => {
  it('classifies known provider IPs', () => {
    assert.equal(getProvider('ws://52.10.20.30:8333'), 'AWS')
    assert.equal(getProvider('ws://5.9.1.2:8333'), 'Hetzner')
    assert.equal(getProvider('ws://144.91.1.2:8333'), 'Contabo')
  })
  it('returns null for unknown / non-IP / loopback', () => {
    assert.equal(getProvider('ws://127.0.0.1:8333'), null)
    assert.equal(getProvider('wss://bridge.example.com:8333'), null)
    assert.equal(getProvider('ws://8.8.8.8:8333'), null) // not in seed table
  })
})

describe('checkPeerDiversity provider cap (inclusion-first)', () => {
  const aws3 = ['ws://52.1.1.1:1', 'ws://52.2.2.2:1', 'ws://54.144.1.1:1'] // 3 AWS, distinct /16s

  it('includes freely below the provider-cap floor (default 8 peers)', () => {
    assert.equal(checkPeerDiversity(aws3, 'ws://18.130.1.1:1').allowed, true) // 4th AWS, total<8 → accept
  })
  it('enforces the cap once the mesh is healthy', () => {
    // lower the floor so we can test cap math without 8 real peers
    const r = checkPeerDiversity(aws3, 'ws://18.130.1.1:1', { minPeersForProviderCap: 3, maxProviderShare: 0.6 })
    assert.equal(r.allowed, false) // (3+1)=4 > floor((3+1)*0.6=2.4)=2
    assert.match(r.reason, /AWS/)
  })
  it('allows a diversifying provider even when the cap is active', () => {
    assert.equal(checkPeerDiversity(aws3, 'ws://5.9.1.2:1', { minPeersForProviderCap: 3 }).allowed, true) // Hetzner
  })
  it('respects a more lenient explicit share', () => {
    const mixed = ['ws://52.1.1.1:1', 'ws://52.2.2.2:1', 'ws://5.9.1.2:1'] // 2 AWS + 1 Hetzner
    const cand = 'ws://54.144.1.1:1' // 3rd AWS
    assert.equal(checkPeerDiversity(mixed, cand, { minPeersForProviderCap: 3, maxProviderShare: 0.6 }).allowed, false)
    assert.equal(checkPeerDiversity(mixed, cand, { minPeersForProviderCap: 3, maxProviderShare: 0.9 }).allowed, true)
  })
  it('allows when below minSubnets peers', () => {
    assert.equal(checkPeerDiversity(['ws://52.1.1.1:1'], 'ws://52.2.2.2:1').allowed, true)
  })
})

describe('isPublicEndpoint', () => {
  it('accepts public ws/wss', () => {
    assert.equal(isPublicEndpoint('ws://52.10.20.30:8333'), true)
    assert.equal(isPublicEndpoint('wss://bridge.example.com:8333'), true)
  })
  it('rejects loopback / private / link-local / reserved IPs', () => {
    for (const ep of ['ws://127.0.0.1:1', 'ws://10.0.0.5:1', 'ws://192.168.1.5:1', 'ws://172.16.4.4:1', 'ws://169.254.1.1:1', 'ws://0.0.0.0:1', 'ws://localhost:1']) {
      assert.equal(isPublicEndpoint(ep), false, ep)
    }
  })
  it('rejects non-ws schemes and garbage', () => {
    assert.equal(isPublicEndpoint('http://52.10.20.30:8333'), false)
    assert.equal(isPublicEndpoint('file:///etc/passwd'), false)
    assert.equal(isPublicEndpoint('not-a-url'), false)
  })
})

// --- onion and placeholder endpoints ---
import { isPublicEndpoint as _isPub, checkPeerDiversity as _check } from '../lib/ip-diversity.js'
import { describe as _d, it as _it } from 'node:test'
import _assert from 'node:assert/strict'

const _ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'

_d('isPublicEndpoint: onion and placeholder', () => {
  _it('admits a valid v3 onion, refuses a malformed or v2 one', () => {
    _assert.equal(_isPub(_ONION), true)
    _assert.equal(_isPub('ws://lbtgmztgmzagmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'), false)
    _assert.equal(_isPub('ws://expyuzz4wqqyqhjn.onion:8333'), false)
    _assert.equal(_isPub('ws://www.lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'), false)
  })
  _it('refuses .invalid and the 0.0.0.0 placeholder', () => {
    _assert.equal(_isPub('ws://leaf.invalid:8333'), false)
    _assert.equal(_isPub('ws://0.0.0.0:0'), false)
    _assert.equal(_isPub('ws://relay.example.org:8333'), true)
  })
})

_d('checkPeerDiversity: onion share cap', () => {
  const clear = Array.from({ length: 4 }, (_, i) => `ws://relay${i}.example.org:8333`)
  _it('allows onion peers while the mesh is small', () => {
    _assert.equal(_check([_ONION, _ONION, _ONION], _ONION).allowed, true)
  })
  _it('blocks an onion that would push onion peers past half, once 8 peers are connected', () => {
    const connected = [...clear, _ONION, _ONION, _ONION, _ONION]
    const r = _check(connected, _ONION)
    _assert.equal(r.allowed, false)
    _assert.match(r.reason, /onion/)
  })
  _it('allows an onion while under the share, and a clearnet host regardless', () => {
    const connected = [...clear, ...clear, _ONION, _ONION]
    _assert.equal(_check(connected, _ONION).allowed, true)
    _assert.equal(_check([...clear, _ONION, _ONION, _ONION, _ONION], 'ws://other.example.org:8333').allowed, true)
  })
  _it('honours onionPeerShare', () => {
    const connected = [...clear, ...clear, _ONION]
    _assert.equal(_check(connected, _ONION, { onionPeerShare: 0.05 }).allowed, false)
  })
})
