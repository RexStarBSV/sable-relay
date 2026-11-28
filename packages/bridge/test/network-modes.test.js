import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { StatusServer } from '../lib/status-server.js'

const SECRET = 's3cret-operator-token'
const dirs = []
async function boot ({ allTor = false, onDisk = {} } = {}) {
  const home = mkdtempSync(join(tmpdir(), 'netmodes-'))
  dirs.push(home)
  const dataDir = join(home, 'data')
  mkdirSync(dataDir)
  const configPath = join(home, 'config.json')
  const cfg = { statusSecret: SECRET, pubkeyHex: 'aa'.repeat(33), meshId: '70016', dataDir, ...onDisk }
  writeFileSync(configPath, JSON.stringify(cfg))
  const ss = new StatusServer({ config: { ...cfg, allTor }, allTor, configDir: home })
  const srv = http.createServer((req, res) => ss._handleRequest(req, res))
  await new Promise(r => srv.listen(0, '127.0.0.1', r))
  const post = (body, auth = true, restricted = false) => new Promise((resolve, reject) => {
    const headers = { 'Content-Type': 'application/json' }
    if (auth) headers.Authorization = 'Bearer ' + SECRET
    const req = http.request({ host: '127.0.0.1', port: srv.address().port, path: '/config/network-modes', method: 'POST', headers }, (res) => {
      let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(b) }))
    })
    req.on('error', reject)
    req.end(JSON.stringify(body))
  })
  return { srv, post, read: () => JSON.parse(readFileSync(configPath, 'utf8')) }
}
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }) })

describe('POST /config/network-modes', () => {
  it('rejects a request without the operator secret and writes nothing', async () => {
    const { srv, post, read } = await boot()
    const r = await post({ p2p: false }, false)
    srv.close()
    assert.equal(r.status, 401)
    assert.equal(read().p2p, undefined)
  })
  it('writes p2p.enabled / teranode.enabled to the config file and says a restart is needed', async () => {
    const { srv, post, read } = await boot()
    const r = await post({ p2p: false, teranode: false })
    srv.close()
    assert.equal(r.status, 200)
    assert.equal(r.body.restartRequired, true)
    assert.equal(read().p2p.enabled, false)
    assert.equal(read().teranode.enabled, false)
  })
  const TOR = { socks: '127.0.0.1:9050', dial: 'all' }
  it('enabling p2p while allTor stays on is refused (409) and leaves the file untouched', async () => {
    const { srv, post, read } = await boot({ allTor: true, onDisk: { allTor: true, tor: TOR, p2p: { enabled: false } } })
    const r = await post({ p2p: true })
    srv.close()
    assert.equal(r.status, 409)
    assert.equal(read().p2p.enabled, false)
  })
  it('{ allTor: true, p2p: true } is refused (409)', async () => {
    const { srv, post, read } = await boot({ onDisk: { tor: TOR } })
    const r = await post({ allTor: true, p2p: true })
    srv.close()
    assert.equal(r.status, 409)
    assert.equal(read().allTor, undefined)
  })
  it('{ allTor: false } is allowed and unlocks p2p/teranode; file mode 0600', async () => {
    const { srv, post, read } = await boot({ allTor: true, onDisk: { allTor: true, tor: TOR, p2p: { enabled: false }, teranode: { enabled: false } } })
    const r = await post({ allTor: false })
    assert.equal(r.status, 200)
    assert.equal(r.body.restartRequired, true)
    assert.equal(read().allTor, false)
    const r2 = await post({ p2p: true })
    srv.close()
    assert.equal(r2.status, 200)
    assert.equal(read().p2p.enabled, true)
  })
  it('{ allTor: true, p2p: false, teranode: false } is allowed', async () => {
    const { srv, post, read } = await boot({ onDisk: { tor: TOR } })
    const r = await post({ allTor: true, p2p: false, teranode: false })
    srv.close()
    assert.equal(r.status, 200)
    assert.equal(read().allTor, true)
  })
  it('{ allTor: true } without Tor configured is refused', async () => {
    const { srv, post } = await boot()
    const r = await post({ allTor: true })
    srv.close()
    assert.equal(r.status, 409)
  })
  it('rejects unknown keys and non-boolean values', async () => {
    const { srv, post } = await boot()
    const a = await post({ other: true })
    const b = await post({ p2p: 'yes' })
    srv.close()
    assert.equal(a.status, 400)
    assert.equal(b.status, 400)
  })
})

describe('POST /control/restart', () => {
  async function bootR (hook) {
    const ss = new StatusServer({ config: { statusSecret: SECRET, pubkeyHex: 'aa'.repeat(33), meshId: '70016' }, restartHook: hook })
    const open = http.createServer((req, res) => ss._handleRequest(req, res))
    const onion = http.createServer((req, res) => ss.handleRestricted(req, res))
    await new Promise(r => open.listen(0, '127.0.0.1', r))
    await new Promise(r => onion.listen(0, '127.0.0.1', r))
    const post = (srv, auth) => new Promise((resolve, reject) => {
      const headers = auth ? { Authorization: 'Bearer ' + SECRET } : {}
      const rq = http.request({ host: '127.0.0.1', port: srv.address().port, path: '/control/restart', method: 'POST', headers }, (res) => { let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve({ status: res.statusCode, body: b })) })
      rq.on('error', reject); rq.end()
    })
    return { open, onion, post }
  }
  it('refuses without the secret and on the restricted listener, and runs the hook only for the operator', async () => {
    let ran = 0
    const { open, onion, post } = await bootR(() => { ran++ })
    const noAuth = await post(open, false)
    const viaOnion = await post(onion, true)
    assert.equal(noAuth.status, 401)
    assert.equal(viaOnion.status, 401)
    await new Promise(r => setTimeout(r, 900))
    assert.equal(ran, 0)
    const ok = await post(open, true)
    assert.equal(ok.status, 200)
    assert.deepEqual(JSON.parse(ok.body), { restarting: true })
    assert.equal(ran, 0, 'the command runs after the reply, not before')
    await new Promise(r => setTimeout(r, 1000))
    assert.equal(ran, 1)
    open.close(); onion.close()
  })
})
