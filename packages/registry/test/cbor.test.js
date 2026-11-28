import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { encode } from 'cborg'
import { encodeRegistration, encodeDeregistration, decodePayload, PROTOCOL_PREFIX } from '../lib/cbor.js'

// Test fixtures
const fakePubkey = new Uint8Array(33).fill(0x02)
const fakeStakeTxid = new Uint8Array(32).fill(0xab)

const validRegistration = {
  endpoint: 'wss://bridge.example.com:8333',
  pubkey: fakePubkey,
  capabilities: ['tx_relay', 'header_sync', 'broadcast', 'address_history'],
  versions: ['1.0'],
  network_version: '1.0',
  stake_txid: fakeStakeTxid,
  mesh_id: 'indelible',
  timestamp: 1741190400
}

const validDeregistration = {
  pubkey: fakePubkey,
  reason: 'shutdown',
  timestamp: 1741190400
}

describe('CBOR encoding', () => {
  describe('registration', () => {
    it('round-trips a valid registration payload', () => {
      const bytes = encodeRegistration(validRegistration)
      assert.ok(bytes instanceof Uint8Array)
      assert.ok(bytes.length > 0)

      const decoded = decodePayload(bytes)
      assert.equal(decoded.action, 'register')
      assert.equal(decoded.endpoint, validRegistration.endpoint)
      assert.deepEqual(decoded.pubkey, fakePubkey)
      assert.deepEqual(decoded.capabilities, validRegistration.capabilities)
      assert.deepEqual(decoded.versions, ['1.0'])
      assert.equal(decoded.network_version, '1.0')
      assert.deepEqual(decoded.stake_txid, fakeStakeTxid)
      assert.equal(decoded.mesh_id, 'indelible')
      assert.equal(decoded.timestamp, 1741190400)
    })

    it('rejects missing endpoint', () => {
      const bad = { ...validRegistration }
      delete bad.endpoint
      assert.throws(() => encodeRegistration(bad), /missing required field: endpoint/)
    })

    it('rejects wrong pubkey length', () => {
      assert.throws(
        () => encodeRegistration({ ...validRegistration, pubkey: new Uint8Array(32) }),
        /pubkey must be 33-byte/
      )
    })

    it('rejects wrong stake_txid length', () => {
      assert.throws(
        () => encodeRegistration({ ...validRegistration, stake_txid: new Uint8Array(16) }),
        /stake_txid must be 32-byte/
      )
    })

    it('rejects non-ws endpoint', () => {
      assert.throws(
        () => encodeRegistration({ ...validRegistration, endpoint: 'http://example.com' }),
        /endpoint must start with ws:\/\/ or wss:\/\//
      )
    })

    it('rejects invalid capability', () => {
      assert.throws(
        () => encodeRegistration({ ...validRegistration, capabilities: ['tx_relay', 'bogus'] }),
        /invalid capability: bogus/
      )
    })
  })

  describe('deregistration', () => {
    it('round-trips a valid deregistration payload', () => {
      const bytes = encodeDeregistration(validDeregistration)
      assert.ok(bytes instanceof Uint8Array)

      const decoded = decodePayload(bytes)
      assert.equal(decoded.action, 'deregister')
      assert.deepEqual(decoded.pubkey, fakePubkey)
      assert.equal(decoded.reason, 'shutdown')
      assert.equal(decoded.timestamp, 1741190400)
    })

    it('rejects missing reason', () => {
      const bad = { ...validDeregistration }
      delete bad.reason
      assert.throws(() => encodeDeregistration(bad), /missing required field: reason/)
    })
  })

  describe('decodePayload', () => {
    it('rejects unknown action', () => {
      const bytes = encode({ action: 'bogus' })
      assert.throws(() => decodePayload(bytes), /unknown action: bogus/)
    })
  })

  describe('protocol prefix', () => {
    it('is the correct string', () => {
      assert.equal(PROTOCOL_PREFIX, 'indelible.bridge-registry')
    })
  })

  describe('payload size', () => {
    it('registration payload is under 400 bytes', () => {
      const bytes = encodeRegistration(validRegistration)
      assert.ok(bytes.length < 400, `payload is ${bytes.length} bytes, expected < 400`)
    })
  })
})

// --- optional endpoints field and endpoint checks ---
import { assertRegistrableEndpoint, isValidOnionV3Host, MAX_RECORD_ENDPOINTS } from '../lib/cbor.js'
import { decodePayload as upstreamDecode } from './fixtures/upstream-cbor.js'

const ONION_V3 = 'lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion'

describe('registration endpoints (onion, list, private refused)', () => {
  const base = {
    endpoint: 'wss://bridge.example.com:8333',
    pubkey: new Uint8Array(33).fill(2),
    capabilities: ['tx_relay'],
    versions: ['1.0'],
    network_version: '1.0',
    stake_txid: new Uint8Array(32).fill(7),
    mesh_id: '70016',
    timestamp: 1700000000
  }

  it('accepts a v3 onion endpoint (72 bytes) as the primary', () => {
    const ep = `ws://${ONION_V3}:8333`
    assert.equal(Buffer.byteLength(ep), 72)
    const decoded = decodePayload(encodeRegistration({ ...base, endpoint: ep }))
    assert.equal(decoded.endpoint, ep)
  })

  it('round-trips an optional endpoints list and the unchanged upstream decoder still decodes it', () => {
    const eps = [`ws://${ONION_V3}:8333`, 'wss://other.example.org:8333']
    const bytes = encodeRegistration({ ...base, endpoints: eps })
    assert.deepEqual(decodePayload(bytes).endpoints, eps)
    const up = upstreamDecode(bytes)
    assert.equal(up.action, 'register')
    assert.equal(up.endpoint, base.endpoint)
    assert.deepEqual(up.endpoints, eps, 'unknown field passes through, nothing throws')
  })

  it('a record without endpoints is byte-identical to what it was before', () => {
    const withUndefined = encodeRegistration({ ...base, endpoints: undefined })
    const without = encodeRegistration(base)
    assert.deepEqual(withUndefined, without)
    assert.deepEqual(encodeRegistration({ ...base, endpoints: [] }), without)
  })

  it('refuses a malformed or v2 onion, private and loopback endpoints, .invalid', () => {
    for (const ep of [
      'ws://abc.onion:8333', 'ws://expyuzz4wqqyqhjn.onion:8333', 'ws://127.0.0.1:8333', 'ws://10.1.2.3:8333',
      'ws://192.168.0.5:8333', 'ws://172.20.0.1:8333', 'ws://169.254.1.1:8333', 'ws://0.0.0.0:0', 'ws://localhost:8333',
      'ws://leaf.invalid:8333', 'ws://[::1]:8333', 'ws://100.64.0.1:8333'
    ]) {
      assert.throws(() => encodeRegistration({ ...base, endpoint: ep }), /endpoint|onion|address/, ep)
    }
    assert.doesNotThrow(() => assertRegistrableEndpoint('ws://203.0.113.5:8333'))
  })

  it('refuses a bad endpoints list: too many, too long, wrong type, private entry', () => {
    const many = Array.from({ length: MAX_RECORD_ENDPOINTS + 1 }, (_, i) => `ws://h${i}.example.org:8333`)
    assert.throws(() => encodeRegistration({ ...base, endpoints: many }), /at most 4/)
    assert.throws(() => encodeRegistration({ ...base, endpoints: ['ws://' + 'a'.repeat(130) + '.example.org:1'] }), /128 bytes/)
    assert.throws(() => encodeRegistration({ ...base, endpoints: [5] }), /string/)
    assert.throws(() => encodeRegistration({ ...base, endpoints: 'nope' }), /array/)
    assert.throws(() => encodeRegistration({ ...base, endpoints: ['ws://127.0.0.1:1'] }), /private|loopback/)
  })

  it('isValidOnionV3Host agrees with the draft vectors', () => {
    assert.equal(isValidOnionV3Host(ONION_V3), true)
    assert.equal(isValidOnionV3Host('2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion'), true)
    assert.equal(isValidOnionV3Host('lbtgmztgmzagmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion'), false)
    assert.equal(isValidOnionV3Host('lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztktxye.onion'), false)
  })
})
