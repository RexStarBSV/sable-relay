import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  isValidOnionV3, classifyEndpoint, statusBaseFor, pickDialOrder, isPlaceholder,
  LEAF_PLACEHOLDER, sanitizeAlternates, resolveAdvertised
} from '../lib/endpoint-util.js'

const B32 = 'abcdefghijklmnopqrstuvwxyz234567'
function b32encode (buf) {
  let bits = 0; let acc = 0; let out = ''
  for (const b of buf) {
    acc = (acc << 8) | b; bits += 8
    while (bits >= 5) { bits -= 5; out += B32[(acc >> bits) & 31] }
    acc &= (1 << bits) - 1
  }
  if (bits) out += B32[(acc << (5 - bits)) & 31]
  return out
}
function onion (pk, version = 3) {
  const chk = createHash('sha3-256').update(Buffer.concat([Buffer.from('.onion checksum'), pk, Buffer.from([version])])).digest().subarray(0, 2)
  return b32encode(Buffer.concat([pk, chk, Buffer.from([version])])) + '.onion'
}
const BASE_PK = Buffer.from('58' + '66'.repeat(31), 'hex')
const SYNTH = onion(BASE_PK)

describe('onion v3 vectors (BRC-101 onion draft)', () => {
  it('the synthetic vector matches the draft', () => {
    assert.equal(SYNTH, 'lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion')
  })
  it('accepts the public torproject address and the synthetic one, any case', () => {
    assert.equal(isValidOnionV3('2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion'), true)
    assert.equal(isValidOnionV3(SYNTH), true)
    assert.equal(isValidOnionV3(SYNTH.toUpperCase()), true)
  })
  it('refuses a changed key character, version 4, a v2 name and a subdomain', () => {
    assert.equal(isValidOnionV3('lbtgmztgmzagmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion'), false)
    assert.equal(isValidOnionV3('lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztktxye.onion'), false)
    assert.equal(isValidOnionV3(onion(BASE_PK, 4)), false)
    assert.equal(isValidOnionV3('expyuzz4wqqyqhjn.onion'), false)
    assert.equal(isValidOnionV3('www.' + SYNTH), false)
    assert.equal(isValidOnionV3('example.com'), false)
    assert.equal(isValidOnionV3(undefined), false)
  })
})

describe('classifyEndpoint', () => {
  it('sorts endpoints into kinds', () => {
    assert.equal(classifyEndpoint(`ws://${SYNTH}:8333`).kind, 'onion')
    assert.equal(classifyEndpoint('ws://abc.onion:8333').kind, 'onion-invalid')
    assert.equal(classifyEndpoint('ws://relay.example.org:8333').kind, 'host')
    assert.equal(classifyEndpoint('ws://203.0.113.5:8333').kind, 'host')
    assert.equal(classifyEndpoint(LEAF_PLACEHOLDER).kind, 'placeholder')
    assert.equal(classifyEndpoint('ws://leaf.invalid:8333').kind, 'placeholder')
    assert.equal(classifyEndpoint('http://x.example').kind, 'invalid')
    assert.equal(classifyEndpoint('nonsense').kind, 'invalid')
    assert.equal(isPlaceholder('ws://a.b.invalid:1'), true)
    assert.equal(isPlaceholder('ws://relay.example.org:1'), false)
  })
})

describe('statusBaseFor', () => {
  it('maps mesh ports to 9333 and others to port + 1000', () => {
    assert.equal(statusBaseFor('ws://h.example:8333'), 'http://h.example:9333')
    assert.equal(statusBaseFor('wss://h.example:18333'), 'https://h.example:9333')
    assert.equal(statusBaseFor('ws://h.example:7000'), 'http://h.example:8000')
    assert.equal(statusBaseFor(`ws://${SYNTH}:8333`), `http://${SYNTH}:9333`)
    assert.equal(statusBaseFor('ws://h.example'), 'http://h.example:9333')
    assert.equal(statusBaseFor('http://h.example:8333'), null)
    assert.equal(statusBaseFor('junk'), null)
    assert.equal(statusBaseFor('ws://h.example:65000'), null)
  })
})

describe('pickDialOrder', () => {
  const on = `ws://${SYNTH}:8333`
  const cl = 'ws://relay.example.org:8333'
  it('without Tor drops onion endpoints', () => {
    assert.deepEqual(pickDialOrder([on, cl], { hasTor: false }), [cl])
  })
  it('with Tor puts the onion first by default and last when preferOnion is false', () => {
    assert.deepEqual(pickDialOrder([cl, on], { hasTor: true }), [on, cl])
    assert.deepEqual(pickDialOrder([on, cl], { hasTor: true, preferOnion: false }), [cl, on])
  })
  it('drops placeholders, bad onions, junk and duplicates', () => {
    assert.deepEqual(pickDialOrder([LEAF_PLACEHOLDER, 'ws://x.onion:1', 'junk', cl, cl, 5], { hasTor: true }), [cl])
  })
})

describe('sanitizeAlternates and resolveAdvertised', () => {
  const on = `ws://${SYNTH}:8333`
  it('caps count and length and removes the primary', () => {
    const many = Array.from({ length: 9 }, (_, i) => `ws://h${i}.example.org:8333`)
    assert.equal(sanitizeAlternates(many).length, 4)
    assert.deepEqual(sanitizeAlternates(['ws://a.example.org:1', 'ws://a.example.org:1'], 'ws://a.example.org:1'), [])
    assert.deepEqual(sanitizeAlternates(['ws://' + 'a'.repeat(200) + '.org:1']), [])
    assert.deepEqual(sanitizeAlternates('nope'), [])
  })
  it('keeps a clearnet endpoint primary and lists the onion from the hostname file', () => {
    const r = resolveAdvertised({ endpoint: 'ws://relay.example.org:8333', onion: { hostnameFile: '/x/hostname' } }, { readFile: () => SYNTH + '\n' })
    assert.equal(r.endpoint, 'ws://relay.example.org:8333')
    assert.deepEqual(r.endpoints, [on])
    assert.equal(r.onionEndpoint, on)
  })
  it('makes the onion primary when it is all there is', () => {
    const r = resolveAdvertised({ onion: { hostnameFile: '/x/hostname' } }, { readFile: () => SYNTH })
    assert.equal(r.endpoint, on)
    assert.deepEqual(r.endpoints, [])
  })
  it('ignores a bad hostname file and says so', () => {
    const r = resolveAdvertised({ endpoint: 'ws://relay.example.org:8333', onion: { hostnameFile: '/x' } }, { readFile: () => 'nope.onion' })
    assert.equal(r.onionEndpoint, null)
    assert.equal(r.warnings.length, 1)
    const r2 = resolveAdvertised({ endpoint: 'ws://relay.example.org:8333', onion: { hostnameFile: '/x' } }, { readFile: () => { throw new Error('x') } })
    assert.equal(r2.warnings.length, 1)
  })
  it('with no config at all advertises what config.endpoint says, untouched', () => {
    const r = resolveAdvertised({ endpoint: 'wss://your-bridge.example.com:8333' })
    assert.equal(r.endpoint, 'wss://your-bridge.example.com:8333')
    assert.deepEqual(r.endpoints, [])
  })
})
