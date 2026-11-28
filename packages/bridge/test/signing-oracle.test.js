import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { PrivateKey } from '@bsv/sdk'
import { createHandshake } from '../lib/handshake.js'
import { verifyIdentityAnswer, createIdentityAnswer } from '../lib/identity.js'

const k = PrivateKey.fromRandom()
const pub = k.toPublicKey().toString()
const hs = () => createHandshake({ wif: k.toWif(), pubkeyHex: pub, endpoint: 'ws://a.onion:8333' })

describe('handshake is not a signing oracle', () => {
  it('a hello whose nonce is the text of an identity payload gets no signature', () => {
    const nonce = 'aa'.repeat(16); const ts = Date.now(); const evil = 'ws://evil.example:8333'
    const payload = Buffer.from(`identity:${pub}:${evil}:${nonce}:${ts}`).toString('hex')
    const r = hs().handleHello({ type: 'hello', pubkey: pub, nonce: payload, versions: ['1.0'], endpoint: 'x' }, new Set([pub]))
    assert.ok(r.error, 'long nonce refused')
    assert.equal(r.message, undefined)
    // the old identity text, signed by anyone, must not verify now
    const forged = { type: 'identity', pubkeyHex: pub, endpoint: evil, endpoints: [], nonce, timestamp: ts, signature: '3006020100020100' }
    assert.equal(verifyIdentityAnswer(forged, { nonce, expectedPubkeyHex: pub }), false)
  })

  it('refuses nonces that are not exactly 64 lowercase hex characters', () => {
    for (const bad of ['aa', 'AA'.repeat(32), 'a'.repeat(63), 'a'.repeat(66), 'zz'.repeat(32), 123]) {
      const r = hs().handleHello({ type: 'hello', pubkey: pub, nonce: bad, versions: ['1.0'], endpoint: 'x' })
      assert.equal(r.error, 'invalid_nonce', String(bad))
    }
    const ok = hs().handleHello({ type: 'hello', pubkey: pub, nonce: 'ab'.repeat(32), versions: ['1.0'], endpoint: 'x' })
    assert.ok(!ok.error)
  })

  it('the initiator will not sign a responder nonce that is not 64 hex', () => {
    const peer = PrivateKey.fromRandom()
    const a = hs()
    const { nonce } = a.createHello()
    const r = a.handleChallengeResponse({ type: 'challenge_response', pubkey: peer.toPublicKey().toString(), nonce: 'ff'.repeat(40), signature: '00', selected_version: '1.0' }, nonce)
    assert.equal(r.error, 'invalid_nonce')
  })

  it('a handshake signature never verifies as an identity answer or an endpoints list', () => {
    const h = hs()
    const answer = createIdentityAnswer({ wif: k.toWif(), pubkeyHex: pub, endpoint: 'ws://a.onion:8333', nonce: 'cd'.repeat(32) })
    assert.equal(verifyIdentityAnswer(answer, { nonce: 'cd'.repeat(32), expectedPubkeyHex: pub }), true)
    // handshake signature over a 32-byte nonce, replayed as the identity signature
    const r = h.handleHello({ type: 'hello', pubkey: pub, nonce: 'cd'.repeat(32), versions: ['1.0'], endpoint: 'x' })
    assert.equal(verifyIdentityAnswer({ ...answer, signature: r.message.signature }, { nonce: 'cd'.repeat(32) }), false)
    // an answer for one host does not verify as an answer for another
    const bound = createIdentityAnswer({ wif: k.toWif(), pubkeyHex: pub, endpoint: 'ws://a.onion:8333', nonce: 'cd'.repeat(32), host: 'a.onion:8333' })
    assert.equal(verifyIdentityAnswer(bound, { nonce: 'cd'.repeat(32), expectedHost: 'a.onion:8333' }), true)
    assert.equal(verifyIdentityAnswer(bound, { nonce: 'cd'.repeat(32), expectedHost: 'b.onion:8333' }), false)
    assert.equal(verifyIdentityAnswer({ ...bound, host: 'b.onion:8333' }, { nonce: 'cd'.repeat(32) }), false)
  })
})
