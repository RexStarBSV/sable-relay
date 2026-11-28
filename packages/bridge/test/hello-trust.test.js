import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import WebSocket from 'ws'
import { PrivateKey } from '@bsv/sdk'
import { PeerManager } from '../lib/peer-manager.js'
import { createHandshake } from '../lib/handshake.js'
import { resolveLeafMode } from '../lib/personal-mode.js'

const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'
const CLEAR = 'wss://relay.example.org:8333'
const id = () => { const k = PrivateKey.fromRandom(); return { wif: k.toWif(), pub: k.toPublicKey().toString() } }

async function server (extra = {}) {
  const me = id()
  const hs = createHandshake({ wif: me.wif, pubkeyHex: me.pub, endpoint: CLEAR })
  const pm = new PeerManager()
  const connects = []
  pm.on('peer:connect', e => connects.push(e))
  await pm.startServer({ port: 0, host: '127.0.0.1', pubkeyHex: me.pub, endpoint: CLEAR, handshake: hs, ...extra })
  return { pm, port: pm._server.address().port, connects, me }
}

/** Open a socket, send msgs[0], and collect what comes back for a moment. */
function talk (port, first, { then } = {}) {
  return new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`)
    const got = []
    let closed = false
    ws.on('error', () => {})
    ws.on('close', () => { closed = true })
    ws.on('open', () => ws.send(JSON.stringify(first)))
    ws.on('message', (d) => { const m = JSON.parse(d.toString()); got.push(m); if (then) then(m, ws) })
    setTimeout(() => { const r = { got, closed: closed || ws.readyState === WebSocket.CLOSED }; ws.terminate(); resolve(r) }, 400)
  })
}

describe('S1: hello endpoints are not proof', () => {
  it('a completed handshake does not take the hello endpoints list as proved alternates', async () => {
    const s = await server()
    const peer = id()
    const peerHs = createHandshake({ wif: peer.wif, pubkeyHex: peer.pub, endpoint: CLEAR, endpoints: [ONION] })
    const { message, nonce } = peerHs.createHello()
    assert.deepEqual(message.endpoints, [ONION])
    await talk(s.port, message, {
      then: (m, ws) => { if (m.type === 'challenge_response') ws.send(JSON.stringify(peerHs.handleChallengeResponse(m, nonce).message)) }
    })
    assert.equal(s.connects.length, 1, 'handshake completed')
    assert.equal('endpoints' in s.connects[0], false, 'no alternates from the hello')
    assert.deepEqual(s.pm.peers.get(peer.pub)._endpoints, [CLEAR])
    await s.pm.shutdown()
  })
})

describe('S1: legacy hello (no nonce, no versions)', () => {
  const legacy = () => ({ type: 'hello', pubkey: id().pub, endpoint: CLEAR })

  it('refused when refuseLegacyHello is on', async () => {
    const s = await server({ refuseLegacyHello: true })
    const msg = legacy()
    const r = await talk(s.port, msg)
    assert.equal(s.pm.peers.has(msg.pubkey), false)
    assert.equal(s.connects.length, 0)
    assert.ok(r.got.some(m => m.type === 'error' && m.error === 'handshake_required'))
    await s.pm.shutdown()
  })

  it('still accepted by default (an unforked bridge older than 0.1.3 sends it)', async () => {
    const s = await server()
    const msg = legacy()
    await talk(s.port, msg)
    assert.equal(s.pm.peers.has(msg.pubkey), true)
    await s.pm.shutdown()
  })

  it('config: the refusal defaults on for an onion-only bridge only, and a boolean overrides', () => {
    const t = { dial: 'all', socks: '127.0.0.1:9050' }
    assert.equal(resolveLeafMode({ endpoint: ONION, tor: t }).refuseLegacyHello, true)
    assert.equal(resolveLeafMode({ endpoint: ONION, tor: t, refuseLegacyHello: false }).refuseLegacyHello, false)
    assert.equal(resolveLeafMode({ endpoint: CLEAR }).refuseLegacyHello, false)
    assert.equal(resolveLeafMode({ endpoint: CLEAR, refuseLegacyHello: true }).refuseLegacyHello, true)
  })
})
