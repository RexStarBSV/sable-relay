import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { EventEmitter } from 'node:events'
import { MeshStatusListener } from '../lib/mesh-status-listener.js'
import { StatusServer } from '../lib/status-server.js'
import { createDialPolicy } from '../lib/dial-policy.js'

const SECRET = 's3cret-status-value'
const CONFIG = { pubkeyHex: 'aa'.repeat(33), endpoint: 'wss://b.example.com:8333', meshId: '70016', statusSecret: SECRET, name: 'operator-label' }
const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'

function get (port, path, { method = 'GET', headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method, headers }, (res) => {
      let body = ''
      res.on('data', d => { body += d })
      res.on('end', () => resolve({ status: res.statusCode, body }))
    })
    req.on('error', reject)
    req.end()
  })
}

async function setup (extra = {}) {
  const pm = new EventEmitter()
  pm.peers = new Map()
  pm.connectedCount = () => 0
  const gossip = { getDirectory: () => [{ pubkeyHex: 'bb'.repeat(33), endpoint: 'ws://other.example.org:8333', endpoints: [ONION], meshId: '70016' }, { pubkeyHex: 'cc'.repeat(33), endpoint: 'ws://x.example.org:7000', meshId: '70016' }] }
  const ss = new StatusServer({ config: CONFIG, peerManager: pm, gossipManager: gossip, advertisedEndpoints: [ONION], ...extra })
  const l = new MeshStatusListener({
    getStatus: () => ss.getStatus({ authenticated: false }),
    getDiscover: ({ host, proto }) => ss.buildDiscover({ host, proto, authenticated: false }),
    getHealth: () => ss.buildHealth(),
    port: 0
  })
  await l.start()
  return { ss, l, port: l.address().port }
}

describe('mesh status listener: only three routes', () => {
  it('binds loopback by default and answers /status, /discover and /health', async () => {
    const { l, port } = await setup()
    assert.equal(l.address().address, '127.0.0.1')
    const st = await get(port, '/status')
    assert.equal(st.status, 200)
    const j = JSON.parse(st.body)
    assert.equal(j.bridge.pubkeyHex, CONFIG.pubkeyHex)
    assert.equal(j.operator, undefined, 'anonymous view')
    assert.equal(j.transports, undefined, 'no operator fields')
    assert.deepEqual(j.bridge.endpoints, [ONION])
    const d = JSON.parse((await get(port, '/discover', { headers: { host: 'abc.onion:9334' } })).body)
    assert.equal(d.bridges[0].statusUrl, 'http://abc.onion:9334/status')
    assert.equal(d.bridges[0].name, undefined, 'operator label is never shown')
    assert.equal(d.bridges[1].statusUrl, 'http://other.example.org:9333/status')
    assert.deepEqual(d.bridges[1].endpoints, [ONION])
    assert.equal(d.bridges[2].statusUrl, 'http://x.example.org:8000/status', 'non-mesh port: port + 1000')
    const h = JSON.parse((await get(port, '/health')).body)
    assert.equal(h.status, 'ok')
    await l.stop()
  })

  it('every other route and method is refused, with or without the operator secret', async () => {
    const { l, port } = await setup()
    const paths = ['/', '/dashboard', '/register', '/deregister', '/update-endpoint', '/broadcast', '/mesh/proxy', '/connect', '/fund', '/jobs/1', '/topology', '/mempool', '/api/bsv-peers', '/.well-known/x402', '/status/../register', '/health/x', '/status.json']
    for (const p of paths) {
      for (const auth of [{}, { Authorization: `Bearer ${SECRET}` }]) {
        const r = await get(port, p + (auth.Authorization ? `?auth=${SECRET}` : ''), { headers: auth })
        assert.equal(r.status, 404, `GET ${p}`)
      }
    }
    for (const m of ['POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH']) {
      const r = await get(port, '/status', { method: m })
      assert.equal(r.status, 405, m)
    }
    // the secret never turns the anonymous view into the operator view
    const withAuth = JSON.parse((await get(port, `/status?auth=${SECRET}`, { headers: { Authorization: `Bearer ${SECRET}` } })).body)
    assert.equal(withAuth.operator, undefined)
    assert.equal(JSON.stringify(withAuth).includes(SECRET), false)
    await l.stop()
  })

  it('the full status server shows the Tor state only to the operator', async () => {
    const policy = createDialPolicy({})
    const ss = new StatusServer({ config: CONFIG, dialPolicy: policy })
    const anon = await ss.getStatus({ authenticated: false })
    assert.equal(anon.transports, undefined)
    const op = await ss.getStatus({ authenticated: true })
    assert.deepEqual(op.transports.tor, { configured: false, dial: 'off', reachable: false })
  })

  it('the restricted listener stops cleanly', async () => {
    const { l, port } = await setup()
    await l.stop()
    await assert.rejects(get(port, '/status'))
  })
})
