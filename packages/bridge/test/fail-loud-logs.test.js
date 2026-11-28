import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { PrivateKey } from '@bsv/sdk'
import { StatusServer } from '../lib/status-server.js'
import { MeshStatusListener } from '../lib/mesh-status-listener.js'

const k = PrivateKey.fromRandom()
const config = { wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), endpoint: 'wss://relay.example.org:8333', statusSecret: 'topsecret-value' }
const get = (port, path) => new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port, path }, (res) => { let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve({ status: res.statusCode, body: b })) }).on('error', reject))

describe('N3: swallowed errors are logged (no secrets)', () => {
  it('MeshStatusListener logs a failing handler and still answers 500', async () => {
    const logs = []
    const l = new MeshStatusListener({ getStatus: async () => { throw new Error('status boom') }, getDiscover: () => ({}), getHealth: () => ({}), port: 0, errorLog: (...a) => logs.push(a.join(' ')) })
    await l.start()
    const r = await get(l.address().port, '/status')
    await l.stop()
    assert.equal(r.status, 500)
    assert.ok(logs.some(x => /status boom/.test(x) && /\/status/.test(x)), JSON.stringify(logs))
  })

  it('handleRestricted logs the error and keeps the bare 500 body', async () => {
    const logs = []
    const ss = new StatusServer({ config, errorLog: (...a) => logs.push(a.join(' ')) })
    ss.getStatus = async () => { throw new Error('restricted boom') }
    const srv = http.createServer((req, res) => ss.handleRestricted(req, res))
    await new Promise(r => srv.listen(0, '127.0.0.1', r))
    const r = await get(srv.address().port, '/status')
    srv.close()
    assert.equal(r.status, 500)
    assert.equal(r.body, 'Internal Server Error')
    assert.ok(logs.some(x => /restricted boom/.test(x)), JSON.stringify(logs))
    assert.ok(!logs.join(' ').includes('topsecret-value'))
  })

  it('a provider call refused for lack of Tor says so once', async () => {
    const logs = []
    const ss = new StatusServer({ config, originProtect: true, dialPolicy: { hasTor: false, mode: 'off', torOnlyFetch: () => Promise.reject(new Error('no Tor route configured (tor.socks)')) }, errorLog: (...a) => logs.push(a.join(' ')) })
    await ss._originCtx.run({ restricted: true }, async () => {
      for (let i = 0; i < 3; i++) await assert.rejects(ss._fetchProvider('https://api.whatsonchain.com/x'), /no Tor route/)
    })
    assert.equal(logs.filter(x => /Tor/.test(x)).length, 1, JSON.stringify(logs))
  })
})

describe('N1: the app SSL check does not bypass Tor', () => {
  it('under tor.dial all the direct https check is skipped with a log line', async () => {
    const logs = []
    const cfg = { ...config, apps: [{ name: 'a', url: 'https://app.example.org', bridgeDomain: 'app.example.org' }] }
    const ss = new StatusServer({ config: cfg, dialPolicy: { hasTor: true, mode: 'all' }, errorLog: (...a) => logs.push(a.join(' ')) })
    let direct = 0
    ss._checkSSL = async () => { direct++; return null }
    const srv = http.createServer((req, res) => ss._handleRequest(req, res))
    await new Promise(r => srv.listen(0, '127.0.0.1', r))
    const r = await get(srv.address().port, '/apps')
    srv.close()
    assert.equal(r.status, 200)
    assert.equal(direct, 0)
    assert.ok(logs.some(x => /SSL/.test(x) && /Tor/.test(x)), JSON.stringify(logs))
  })

  it('without tor.dial all the check runs as before (control)', async () => {
    const cfg = { ...config, apps: [{ name: 'a', url: 'https://app.example.org', bridgeDomain: 'app.example.org' }] }
    const ss = new StatusServer({ config: cfg, dialPolicy: { hasTor: true, mode: 'onion' } })
    let direct = 0
    ss._checkSSL = async () => { direct++; return null }
    const srv = http.createServer((req, res) => ss._handleRequest(req, res))
    await new Promise(r => srv.listen(0, '127.0.0.1', r))
    await get(srv.address().port, '/apps')
    srv.close()
    assert.equal(direct, 1)
  })
})
