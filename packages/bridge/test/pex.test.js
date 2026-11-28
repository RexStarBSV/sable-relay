import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { peerSupportsPex, buildPeerList, rankReconnectPointers, selectDialTargets } from '../lib/pex.js'

describe('peerSupportsPex', () => {
  it('true for v1.1+, false for v1.0 / none', () => {
    assert.equal(peerSupportsPex({ protocolVersion: '1.1' }), true)
    assert.equal(peerSupportsPex({ protocolVersion: '1.0' }), false)
    assert.equal(peerSupportsPex({}), false)
    assert.equal(peerSupportsPex(null), false)
  })
})

describe('buildPeerList', () => {
  const peers = new Map([
    ['pkA', { endpoint: 'ws://a:1', connected: true, protocolVersion: '1.1' }],
    ['pkB', { endpoint: 'ws://b:1', readyState: 1, protocolVersion: '1.0' }],
    ['pkC', { endpoint: null, connected: true }], // no endpoint → skipped
    ['pkD', { endpoint: 'ws://d:1', connected: false }] // not connected → skipped
  ])
  it('includes only connected peers with endpoints + reconnect fields', () => {
    const list = buildPeerList(peers, { getLastSeen: () => 123, getScore: () => 0.7 })
    assert.deepEqual(list.map(p => p.pubkeyHex).sort(), ['pkA', 'pkB'])
    const a = list.find(p => p.pubkeyHex === 'pkA')
    assert.deepEqual(a, { pubkeyHex: 'pkA', endpoint: 'ws://a:1', version: '1.1', lastSeen: 123, score: 0.7 })
  })
  it('caps at max', () => {
    const many = new Map(Array.from({ length: 50 }, (_, i) => [`pk${i}`, { endpoint: `ws://h${i}:1`, connected: true }]))
    assert.equal(buildPeerList(many, { max: 5 }).length, 5)
  })
})

describe('rankReconnectPointers', () => {
  it('sorts by score desc, then lastSeen desc', () => {
    const ranked = rankReconnectPointers([
      { pubkeyHex: 'low', score: 0.1, lastSeen: 100 },
      { pubkeyHex: 'hi', score: 0.9, lastSeen: 50 },
      { pubkeyHex: 'mid-new', score: 0.5, lastSeen: 200 },
      { pubkeyHex: 'mid-old', score: 0.5, lastSeen: 100 }
    ])
    assert.deepEqual(ranked.map(p => p.pubkeyHex), ['hi', 'mid-new', 'mid-old', 'low'])
  })
})

describe('selectDialTargets', () => {
  const isPublic = (ep) => !ep.includes('127.0.0.1') && !ep.includes('10.0.0')
  it('excludes self / known / malformed / non-public; ranks best-first', () => {
    const peers = [
      { pubkeyHex: 'self', endpoint: 'ws://1.2.3.4:1', score: 1 },
      { pubkeyHex: 'known', endpoint: 'ws://1.2.3.5:1', score: 1 },
      { pubkeyHex: 'priv', endpoint: 'ws://10.0.0.9:1', score: 1 }, // non-public → dropped
      { pubkeyHex: 'bad', endpoint: null, score: 1 }, // malformed → dropped
      { pubkeyHex: 'good-hi', endpoint: 'ws://1.2.3.6:1', score: 0.9, lastSeen: 10 },
      { pubkeyHex: 'good-lo', endpoint: 'ws://1.2.3.7:1', score: 0.2, lastSeen: 10 }
    ]
    const targets = selectDialTargets(peers, {
      selfPubkey: 'self',
      hasPeer: (pk) => pk === 'known',
      isPublic
    })
    assert.deepEqual(targets.map(t => t.pubkeyHex), ['good-hi', 'good-lo'])
  })
})
