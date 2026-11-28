import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { StatusServer } from '../lib/status-server.js'
import { BSVNodeClient, DEFAULT_SEEDS, KNOWN_SEEDS } from '../lib/bsv-node-client.js'

const SECRET = 's3cret-operator-token'
const dirs = []
async function boot () {
  const home = mkdtempSync(join(tmpdir(), 'dnsseeds-'))
  dirs.push(home)
  const dataDir = join(home, 'data')
  mkdirSync(dataDir)
  const cfg = { statusSecret: SECRET, pubkeyHex: 'aa'.repeat(33), meshId: '70016', dataDir }
  writeFileSync(join(home, 'config.json'), JSON.stringify(cfg))
  const ss = new StatusServer({ config: cfg, configDir: home })
  const srv = http.createServer((req, res) => ss._handleRequest(req, res))
  await new Promise(r => srv.listen(0, '127.0.0.1', r))
  const post = (body, auth = true) => new Promise((resolve, reject) => {
    const headers = { 'Content-Type': 'application/json' }
    if (auth) headers.Authorization = 'Bearer ' + SECRET
    const req = http.request({ host: '127.0.0.1', port: srv.address().port, path: '/config/dns-seeds', method: 'POST', headers }, (res) => {
      let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(b) }))
    })
    req.on('error', reject)
    req.end(JSON.stringify(body))
  })
  return { srv, post, read: () => JSON.parse(readFileSync(join(home, 'config.json'), 'utf8')) }
}
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }) })

describe('POST /config/dns-seeds', () => {
  it('401 without the operator secret and writes nothing', async () => {
    const { srv, post, read } = await boot()
    const r = await post({ seeds: ['seed.indelible.one'] }, false)
    srv.close()
    assert.equal(r.status, 401)
    assert.equal(read().dnsSeeds, undefined)
  })
  it('valid subset is written and a restart is required', async () => {
    const { srv, post, read } = await boot()
    const r = await post({ seeds: ['seed.indelible.one', 'seed.cascharia.com'] })
    srv.close()
    assert.equal(r.status, 200)
    assert.equal(r.body.restartRequired, true)
    assert.deepEqual(read().dnsSeeds, ['seed.indelible.one', 'seed.cascharia.com'])
  })
  it('order kept, duplicates dropped', async () => {
    const { srv, post, read } = await boot()
    const r = await post({ seeds: ['seed.cascharia.com', 'seed.indelible.one', 'seed.cascharia.com'] })
    srv.close()
    assert.equal(r.status, 200)
    assert.deepEqual(read().dnsSeeds, ['seed.cascharia.com', 'seed.indelible.one'])
  })
  it('an unknown hostname is rejected 400 and nothing is written', async () => {
    const { srv, post, read } = await boot()
    const r = await post({ seeds: ['seed.indelible.one', 'evil.example.com'] })
    const r2 = await post({ seeds: [42] })
    srv.close()
    assert.equal(r.status, 400)
    assert.equal(r2.status, 400)
    assert.equal(read().dnsSeeds, undefined)
  })
  it('an empty or missing list is rejected', async () => {
    const { srv, post, read } = await boot()
    const r = await post({ seeds: [] })
    const r2 = await post({})
    srv.close()
    assert.equal(r.status, 400)
    assert.equal(r2.status, 400)
    assert.equal(read().dnsSeeds, undefined)
  })
})

describe('BSVNodeClient DNS seeds', () => {
  it('DEFAULT_SEEDS is the four known seeds with indelible.one first', () => {
    assert.equal(DEFAULT_SEEDS[0], 'seed.indelible.one')
    assert.deepEqual([...DEFAULT_SEEDS].sort(), [...KNOWN_SEEDS].sort())
  })
  it('opts.seeds overrides; empty or absent falls back to DEFAULT_SEEDS', () => {
    const a = new BSVNodeClient({ seeds: ['seed.cascharia.com'] })
    const b = new BSVNodeClient({ seeds: [] })
    const c = new BSVNodeClient()
    assert.deepEqual(a._seeds, ['seed.cascharia.com'])
    assert.deepEqual(b._seeds, [...DEFAULT_SEEDS])
    assert.deepEqual(c._seeds, [...DEFAULT_SEEDS])
    a.disconnect(); b.disconnect(); c.disconnect()
  })
})
