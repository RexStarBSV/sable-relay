import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import dns from 'node:dns'
import { PrivateKey } from '@bsv/sdk'
import { PeerManager } from '../lib/peer-manager.js'
import { PeerConnection } from '../lib/peer-connection.js'
import { createHandshake } from '../lib/handshake.js'
import { probeEndpoint } from '../lib/endpoint-probe.js'
import { createDialPolicy } from '../lib/dial-policy.js'
import { startFakeSocks } from './helpers/fake-socks.js'

const ONION = 'lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion'
const wait = (ms) => new Promise(r => setTimeout(r, ms))

function mkIdentity (endpoint) {
  const k = PrivateKey.fromRandom()
  const pubkeyHex = k.toPublicKey().toString()
  return { pubkeyHex, wif: k.toWif(), handshake: createHandshake({ wif: k.toWif(), pubkeyHex, endpoint }) }
}

describe('stage 1: two bridges over a fake Tor (offline)', () => {
  it('a bridge dials another one by onion name through SOCKS and the handshake completes', async () => {
    const aId = mkIdentity(`ws://${ONION}:8333`)
    const bId = mkIdentity('ws://relay.example.org:8333')
    const server = new PeerManager()
    await server.startServer({ port: 0, host: '127.0.0.1', pubkeyHex: aId.pubkeyHex, endpoint: `ws://${ONION}:8333`, handshake: aId.handshake, registeredPubkeys: null })
    const port = server._server.address().port
    const socks = await startFakeSocks({ [`${ONION}:8333`]: { port } })
    const policy = createDialPolicy({ socks: socks.address })

    const origLookup = dns.lookup
    let lookups = 0
    dns.lookup = (...a) => { lookups++; return origLookup(...a) }
    const client = new PeerManager()
    client.setDialOptions({ agentFor: policy.agentFor, hasTor: policy.hasTor, preferOnion: true })
    try {
      const gotConnect = new Promise((resolve) => server.once('peer:connect', resolve))
      const conn = client.connectToPeer({ pubkeyHex: aId.pubkeyHex, endpoint: `ws://${ONION}:8333` })
      const { message, nonce } = bId.handshake.createHello()
      conn.on('open', () => conn.send(message))
      conn.on('message', (m) => {
        if (m.type !== 'challenge_response') return
        const r = bId.handshake.handleChallengeResponse(m, nonce, null)
        assert.equal(r.error, undefined)
        conn.send(r.message)
      })
      const ev = await Promise.race([gotConnect, wait(3000).then(() => null)])
      assert.ok(ev, 'handshake completed over the fake Tor')
      assert.equal(ev.pubkeyHex, bId.pubkeyHex)
      assert.equal(socks.requests[0].name, ONION)
      assert.equal(socks.requests[0].atyp, 3)
      assert.equal(lookups, 0)
    } finally {
      dns.lookup = origLookup
      await client.shutdown(); await server.shutdown(); await socks.close()
    }
  })

  it('an onion endpoint with no agent is never dialed and the probe fails closed', async () => {
    const pc = new PeerConnection({ endpoint: `ws://${ONION}:8333`, pubkeyHex: 'p' })
    const errs = []
    pc.on('error', e => errs.push(e.message))
    pc.connect()
    assert.equal(errs.length, 1)
    assert.match(errs[0], /needs Tor/)
    pc.destroy()
    assert.equal(await probeEndpoint(`ws://${ONION}:8333`), false)
  })

  it('probeEndpoint works through an agent', async () => {
    const aId = mkIdentity('ws://x.example:1')
    const server = new PeerManager()
    await server.startServer({ port: 0, host: '127.0.0.1', pubkeyHex: aId.pubkeyHex, endpoint: 'ws://x.example:1', handshake: aId.handshake })
    const socks = await startFakeSocks({ [`${ONION}:8333`]: { port: server._server.address().port } })
    const policy = createDialPolicy({ socks: socks.address })
    assert.equal(await probeEndpoint(`ws://${ONION}:8333`, 5000, { agent: policy.agentFor(`ws://${ONION}:8333`, 'probe') }), true)
    await server.shutdown(); await socks.close()
  })

  it('alternates: a failed first endpoint rotates to the next before backing off', async () => {
    const aId = mkIdentity('ws://x.example:1')
    const server = new PeerManager()
    await server.startServer({ port: 0, host: '127.0.0.1', pubkeyHex: aId.pubkeyHex, endpoint: 'ws://x.example:1', handshake: aId.handshake })
    const good = `ws://127.0.0.1:${server._server.address().port}`
    const dead = 'ws://127.0.0.1:1'
    const pc = new PeerConnection({ endpoint: dead, endpoints: [dead, good], pubkeyHex: 'p' })
    pc._reconnectDelay = 20
    pc.on('error', () => {})
    const opened = new Promise(resolve => pc.once('open', resolve))
    pc.connect()
    await Promise.race([opened, wait(3000)])
    assert.equal(pc.connected, true)
    assert.equal(pc.endpoint, good)
    pc.destroy(); await server.shutdown()
  })

  it('after 10 failures in a row the retry delay cap rises to the long backoff', () => {
    const pc = new PeerConnection({ endpoint: 'ws://127.0.0.1:1', pubkeyHex: 'p', longBackoffMs: 600000 })
    pc._reconnectDelay = 60000
    pc._failures = 3
    pc._scheduleReconnect(); clearTimeout(pc._reconnectTimer)
    assert.equal(pc._reconnectDelay, 60000, 'capped at 60 s before 10 failures')
    pc._failures = 10
    pc._scheduleReconnect(); clearTimeout(pc._reconnectTimer)
    assert.equal(pc._reconnectDelay, 120000)
  })

  it('connectToPeer without Tor skips an onion-only peer and orders alternates', () => {
    const pm = new PeerManager()
    assert.equal(pm.connectToPeer({ pubkeyHex: 'a', endpoint: `ws://${ONION}:8333`, endpoints: [`ws://${ONION}:8333`] }), null)
    pm.setDialOptions({ hasTor: false })
    const c = pm.connectToPeer({ pubkeyHex: 'b', endpoint: `ws://${ONION}:8333`, endpoints: ['ws://127.0.0.1:1'] })
    assert.equal(c.endpoint, 'ws://127.0.0.1:1')
    c.destroy(); pm.peers.clear()
  })
})

describe('dial policy', () => {
  it('modes: off by default, onion when socks is set, all sends everything through Tor', async () => {
    const socks = await startFakeSocks()
    assert.equal(createDialPolicy({}).mode, 'off')
    const onionMode = createDialPolicy({ socks: socks.address })
    assert.equal(onionMode.mode, 'onion')
    assert.ok(onionMode.agentFor(`ws://${ONION}:8333`))
    assert.equal(onionMode.agentFor('ws://relay.example.org:8333'), undefined)
    const all = createDialPolicy({ socks: socks.address, dial: 'all' })
    assert.ok(all.agentFor('ws://relay.example.org:8333'))
    assert.ok(all.usesTor('http://relay.example.org:9333/status'))
    assert.equal(createDialPolicy({ socks: socks.address, dial: 'off' }).hasTor, false)
    assert.throws(() => createDialPolicy({ dial: 'all' }), /tor.socks/)
    assert.throws(() => createDialPolicy({ socks: socks.address, dial: 'bogus' }))
    await socks.close()
  })
  it('canDial: refuses placeholders, onion without Tor (log once) and backed-off endpoints', () => {
    const logs = []
    const p = createDialPolicy({}, { log: (m) => logs.push(m) })
    assert.deepEqual(p.canDial('ws://0.0.0.0:0'), { ok: false, reason: 'placeholder' })
    assert.equal(p.canDial(`ws://${ONION}:8333`).reason, 'no-tor')
    assert.equal(p.canDial(`ws://${ONION}:8333`).reason, 'no-tor')
    assert.equal(logs.length, 1)
    assert.equal(p.canDial('ws://relay.example.org:8333').ok, true)
    p.backoff.recordFailure('ws://relay.example.org:8333')
    assert.deepEqual(p.canDial('ws://relay.example.org:8333'), { ok: false, reason: 'backoff' })
  })
})

describe('dial policy probe (the Probe failed flood)', () => {
  it('a dead endpoint is probed once, then skipped until its retry time', async () => {
    let t = 0
    const { DialBackoff } = await import('../lib/dial-backoff.js')
    const p = createDialPolicy({}, { backoff: new DialBackoff({ now: () => t }) })
    let calls = 0
    const dead = async () => { calls++; return false }
    const ep = 'ws://relay.example.org:8333'
    const r1 = await p.probe(ep, dead)
    assert.equal(r1.ok, false); assert.equal(r1.firstFailure, true)
    for (let i = 0; i < 30; i++) assert.deepEqual(await p.probe(ep, dead), { ok: false, skipped: 'backoff' })
    assert.equal(calls, 1, 'PEX refreshes do not re-probe a dead endpoint')
    t += 61000
    const r2 = await p.probe(ep, dead)
    assert.equal(r2.firstFailure, false); assert.equal(r2.retryInMs, 120000)
    assert.equal(calls, 2)
    t += 200000
    assert.equal((await p.probe(ep, async () => true)).ok, true)
    assert.equal(p.backoff.failures(ep), 0)
  })
  it('passes the Tor agent for an onion probe and never probes one without Tor', async () => {
    const socks = await startFakeSocks()
    const withTor = createDialPolicy({ socks: socks.address })
    let seen
    await withTor.probe(`ws://${ONION}:8333`, async (e, ms, o) => { seen = o; return true })
    assert.ok(seen.agent)
    const noTor = createDialPolicy({})
    let called = false
    assert.deepEqual(await noTor.probe(`ws://${ONION}:8333`, async () => { called = true; return true }), { ok: false, skipped: 'no-tor' })
    assert.equal(called, false)
    await socks.close()
  })
})
