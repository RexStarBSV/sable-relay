import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { EventEmitter } from 'node:events'
import WebSocket from 'ws'
import { PrivateKey } from '@bsv/sdk'
import { MeshStatusListener } from '../lib/mesh-status-listener.js'
import { StatusServer, RESTRICTED_WALLET_ROUTES } from '../lib/status-server.js'
import { PeerManager } from '../lib/peer-manager.js'
import { createHandshake } from '../lib/handshake.js'
import { createIdentityAnswer, verifyIdentityAnswer } from '../lib/identity.js'
import { buildBroadcastPrice } from '../lib/x402-endpoints.js'

const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'
const SECRET = 'operator-secret-value'
const NONCE = 'ab'.repeat(16)
const PAYTO = PrivateKey.fromRandom().toPublicKey().toAddress()

function mkConfig (extra = {}) {
  const k = PrivateKey.fromRandom()
  return { wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), endpoint: 'wss://b.example.com:8333', meshId: '70016', statusSecret: SECRET, ...extra }
}

function request (port, path, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method, headers }, (res) => {
      let b = ''
      res.on('data', d => { b += d })
      res.on('end', () => resolve({ status: res.statusCode, body: b }))
    })
    req.on('error', reject)
    if (body) req.write(body)
    req.end()
  })
}

async function restricted (config, { withBroadcast = true } = {}) {
  const pm = new EventEmitter(); pm.peers = new Map(); pm.connectedCount = () => 0
  const store = { cleanupStaleClaims: async () => {}, hasPaidAttempt: async () => false }
  const ss = new StatusServer({ config, peerManager: pm, store, advertisedEndpoints: [ONION] })
  const l = new MeshStatusListener({ getStatus: () => ss.getStatus(), getDiscover: (c) => ss.buildDiscover(c), getHealth: () => ss.buildHealth(), port: 0 })
  for (const [m, p] of RESTRICTED_WALLET_ROUTES) {
    if (p === '/api/broadcast' && !withBroadcast) continue
    l.mount(m, p, (req, res) => ss.handleRestricted(req, res))
  }
  await l.start()
  return { ss, l, port: l.address().port }
}

describe('(a) signed identity answer', () => {
  it('signs key, endpoints and nonce; verifies; fails for a wrong nonce, key, age or tampering', () => {
    const c = mkConfig()
    const a = createIdentityAnswer({ wif: c.wif, pubkeyHex: c.pubkeyHex, endpoint: c.endpoint, endpoints: [ONION], nonce: NONCE })
    assert.equal(a.pubkeyHex, c.pubkeyHex)
    assert.deepEqual(a.endpoints, [ONION])
    assert.equal(verifyIdentityAnswer(a, { nonce: NONCE, expectedPubkeyHex: c.pubkeyHex }), true)
    assert.equal(verifyIdentityAnswer(a, { nonce: 'cd'.repeat(16) }), false)
    assert.equal(verifyIdentityAnswer(a, { nonce: NONCE, expectedPubkeyHex: mkConfig().pubkeyHex }), false)
    assert.equal(verifyIdentityAnswer({ ...a, endpoints: ['ws://evil.example.net:8333'] }, { nonce: NONCE }), false)
    assert.equal(verifyIdentityAnswer({ ...a, endpoint: 'ws://evil.example.net:8333' }, { nonce: NONCE }), false)
    assert.equal(verifyIdentityAnswer(a, { nonce: NONCE, now: Date.now() + 3600000 }), false)
    assert.throws(() => createIdentityAnswer({ wif: c.wif, pubkeyHex: c.pubkeyHex, endpoint: c.endpoint, nonce: 'zz' }), /nonce/)
  })

  it('is served on the restricted listener, ignoring the operator secret, and refuses a bad nonce', async () => {
    const c = mkConfig()
    const { l, port } = await restricted(c)
    const r = await request(port, `/identity?nonce=${NONCE}&auth=${SECRET}`, { headers: { Authorization: `Bearer ${SECRET}` } })
    assert.equal(r.status, 200)
    const a = JSON.parse(r.body)
    assert.equal(verifyIdentityAnswer(a, { nonce: NONCE, expectedPubkeyHex: c.pubkeyHex }), true)
    assert.deepEqual(a.endpoints, [ONION])
    assert.equal((await request(port, '/identity')).status, 400)
    assert.equal((await request(port, '/identity?nonce=short')).status, 400)
    await l.stop()
  })

  it('is served on the status server itself', async () => {
    const c = mkConfig({ statusPort: 0 })
    const ss = new StatusServer({ config: c, port: 19871, advertisedEndpoints: [ONION] })
    await ss.start()
    const r = await request(19871, `/identity?nonce=${NONCE}`)
    assert.equal(verifyIdentityAnswer(JSON.parse(r.body), { nonce: NONCE, expectedPubkeyHex: c.pubkeyHex }), true)
    await ss.stop()
  })

  it('is served on the mesh listener (WebSocket port), which still accepts WebSocket peers', async () => {
    const c = mkConfig()
    const pm = new PeerManager()
    await pm.startServer({
      port: 0, host: '127.0.0.1', pubkeyHex: c.pubkeyHex, endpoint: c.endpoint,
      handshake: createHandshake({ wif: c.wif, pubkeyHex: c.pubkeyHex, endpoint: c.endpoint }),
      identityHandler: (nonce) => createIdentityAnswer({ wif: c.wif, pubkeyHex: c.pubkeyHex, endpoint: c.endpoint, nonce })
    })
    const port = pm._server.address().port
    const r = await request(port, `/identity?nonce=${NONCE}`)
    assert.equal(r.status, 200)
    assert.equal(verifyIdentityAnswer(JSON.parse(r.body), { nonce: NONCE, expectedPubkeyHex: c.pubkeyHex }), true)
    assert.equal((await request(port, '/identity?nonce=x')).status, 400)
    assert.equal((await request(port, '/other')).status, 426, 'other plain HTTP gets 426 as before')
    const ws = new WebSocket(`ws://127.0.0.1:${port}`)
    await new Promise((resolve, reject) => { ws.on('open', resolve); ws.on('error', reject) })
    ws.close()
    await pm.shutdown()
  })
})

describe('(c) broadcast price without sending a transaction', () => {
  it('reads the existing x402 price table; free and disabled give 0; dialect unchanged', () => {
    const priced = buildBroadcastPrice({ x402: { enabled: true, payTo: '1PayTo', endpoints: { 'POST:/api/broadcast': 25, 'POST:/v1/tx': 40 } } })
    assert.equal(priced.satoshis, 25)
    assert.equal(priced.scheme, 'bsv-direct')
    assert.equal(priced.proofHeader, 'X-402-Proof')
    assert.equal(priced.payTo, '1PayTo')
    assert.deepEqual(priced.routes.map(r => [r.method, r.path, r.satoshis]), [['POST', '/api/broadcast', 25], ['POST', '/broadcast', 0], ['POST', '/v1/tx', 40]])
    assert.equal(buildBroadcastPrice({ x402: { enabled: false, payTo: 'x', endpoints: { 'POST:/api/broadcast': 25 } } }).satoshis, 0)
    assert.equal(buildBroadcastPrice({}).satoshis, 0)
  })
  it('GET /broadcast/price answers on the restricted listener and the existing /price is not touched', async () => {
    const { l, port } = await restricted(mkConfig({ x402: { enabled: true, payTo: '1PayTo', endpoints: { 'POST:/api/broadcast': 25 } } }))
    const j = JSON.parse((await request(port, '/broadcast/price')).body)
    assert.equal(j.satoshis, 25)
    assert.equal((await request(port, '/price')).status, 404, '/price (exchange rate) is not a mounted wallet route')
    await l.stop()
  })
})

describe('(b) broadcast on the restricted listener', () => {
  it('is mounted, runs under the x402 gate even with the operator secret, and is not operator-authenticated', async () => {
    const { l, port } = await restricted(mkConfig({ x402: { enabled: true, payTo: PAYTO, endpoints: { 'POST:/api/broadcast': 25 } } }))
    const r = await request(port, `/api/broadcast?auth=${SECRET}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${SECRET}` }, body: JSON.stringify({ rawTx: 'ab' }) })
    assert.equal(r.status, 402, 'the secret does not bypass payment on this listener')
    const j = JSON.parse(r.body)
    assert.equal(j.scheme, 'bsv-direct')
    assert.equal(j.satoshis, 25)
    await l.stop()
  })
  it('with no price set it reaches the broadcast handler (bad input is refused by it, nothing is sent)', async () => {
    const { l, port } = await restricted(mkConfig())
    const r = await request(port, '/api/broadcast', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ rawTx: 'not hex' }) })
    assert.equal(r.status, 400)
    assert.match(r.body, /Invalid hex/)
    await l.stop()
  })
  it('meshStatus.broadcast false leaves the route out; wrong method is 405; the rest stays 404', async () => {
    const { l, port } = await restricted(mkConfig(), { withBroadcast: false })
    assert.equal((await request(port, '/api/broadcast', { method: 'POST', body: '{}' })).status, 404)
    await l.stop()
    const r2 = await restricted(mkConfig())
    assert.equal((await request(r2.port, '/api/broadcast')).status, 405)
    for (const p of ['/broadcast', '/register', '/dashboard', '/v1/tx', '/mesh/proxy', '/connect']) {
      assert.equal((await request(r2.port, p, { method: 'POST', body: '{}' })).status, 404, p)
    }
    await r2.l.stop()
  })
  it('the mount hook adds a route for a later wallet endpoint', async () => {
    const { l, port } = await restricted(mkConfig())
    l.mount('POST', '/v1/tx', (req, res) => { res.writeHead(200); res.end('mounted') })
    assert.equal((await request(port, '/v1/tx', { method: 'POST', body: '{}' })).body, 'mounted')
    await l.stop()
  })
})
