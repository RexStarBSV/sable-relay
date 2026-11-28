import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { isPublicEndpoint } from '../lib/ip-diversity.js'
import { isPublicMultiaddr } from '../lib/teranode-peerstore.js'

describe('IPv6 literals in isPublicEndpoint', () => {
  const nonPublic = ['::1', '::', 'fd00::1', 'fc12::1', 'fe80::1', 'febf::1', '::ffff:127.0.0.1', '::ffff:10.1.2.3',
    '::ffff:192.168.0.1', '::ffff:7f00:1', '::ffff:a00:1', '2001:db8::1', 'ff02::1', '64:ff9b::7f00:1', '::127.0.0.1']
  for (const h of nonPublic) {
    it(`ws://[${h}] is not public`, () => assert.equal(isPublicEndpoint(`ws://[${h}]:8333`), false))
  }
  const pub = ['2606:4700:4700::1111', '2a00:1450:4001:81b::200e', '::ffff:8.8.8.8']
  for (const h of pub) {
    it(`ws://[${h}] is public`, () => assert.equal(isPublicEndpoint(`wss://[${h}]:8333`), true))
  }
})

describe('IPv6 in isPublicMultiaddr', () => {
  const bad = ['::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '2001:db8::5']
  for (const h of bad) it(`/ip6/${h} is not public`, () => assert.equal(isPublicMultiaddr(`/ip6/${h}/tcp/9905`), false))
  it('a global v6 address is public', () => assert.equal(isPublicMultiaddr('/ip6/2606:4700:4700::1111/tcp/9905'), true))
})
