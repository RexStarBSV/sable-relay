import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PrivateKey } from '@bsv/sdk'
import { StatusServer } from '../lib/status-server.js'

const k = PrivateKey.fromRandom()
const SECRET_IP = '203.0.113.77'
const config = { wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), endpoint: 'ws://x.onion:8333', name: 'operator-label', meshId: '70016' }
const bsvNodeClient = { on () {}, connectedCount: 1, bestHeight: 10, bestHash: 'aa', lastHeightAt: 1, peerList: [{ addr: SECRET_IP + ':8333' }] }
const teranodeClient = {
  on () {},
  getStatus: () => ({
    enabled: true, connected: true, peers: 2, feeRateSatPerByte: 0.1, blocks: 1, subtrees: 2, rejected: 0,
    connectedPeerAddrs: ['/ip4/' + SECRET_IP + '/tcp/9905/p2p/Qm1'], connectedPeers: [{ addr: SECRET_IP }],
    lastDialErrors: [{ addr: SECRET_IP }], nodes: [{ peerId: 'x', minerName: 'm' }], bootstrapAddrs: ['/ip4/' + SECRET_IP + '/tcp/1']
  })
}
const ss = new StatusServer({ config, bsvNodeClient, teranodeClient })
const srv = http.createServer((req, res) => ss.handleRestricted(req, res))
await new Promise(r => srv.listen(0, '127.0.0.1', r))
const port = srv.address().port
after(() => srv.close())
const get = (path) => new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port, path }, (res) => { let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve(b)) }).on('error', reject))

describe('anonymous /status and /discover use an allowlist', () => {
  it('leaks no peer address, no label, no machine facts', async () => {
    const body = await get('/status')
    assert.ok(!body.includes(SECRET_IP), 'no peer ip')
    assert.ok(!body.includes('operator-label'), 'no bridge name')
    const s = JSON.parse(body)
    assert.equal(s.system, undefined)
    assert.deepEqual(s.peers.list, [])
    assert.equal(s.bsvNode.peerList, undefined)
    for (const f of ['connectedPeerAddrs', 'connectedPeers', 'lastDialErrors', 'bootstrapAddrs']) assert.equal(s.teranode[f], undefined, f)
    assert.equal(s.bridge.name, undefined)
    assert.equal(s.bridge.pubkeyHex, config.pubkeyHex)
    assert.equal(s.bsvNode.height, 10)
  })

  it('withholds the Tor state, the leaf flag and the Teranode node table over the restricted listener', async () => {
    const s = JSON.parse(await get('/status'))
    for (const f of ['tor', 'leaf', 'allTor', 'transports']) assert.equal(s[f], undefined, f)
    assert.equal(s.teranode.nodes, undefined)
  })

  it('the operator-only capabilities object is absent on the restricted listener and present in the operator status', async () => {
    const anon = JSON.parse(await get('/status'))
    assert.equal(anon.capabilities, undefined)
    const full = await ss.getStatus({ authenticated: true })
    assert.equal(full.capabilities.brc101.supported, false)
    assert.equal(full.capabilities.overlay.supported, false)
    assert.equal(typeof full.capabilities.payment.supported, 'boolean')
    assert.equal(typeof full.capabilities.brc104.supported, 'boolean')
  })

  it('storage and process facts are operator-only: present in the operator status, absent on the restricted listener', async () => {
    const anon = JSON.parse(await get('/status'))
    assert.equal(anon.storage, undefined)
    assert.equal(anon.process, undefined)
    const dir = mkdtempSync(join(tmpdir(), 'sz-'))
    writeFileSync(join(dir, 'a'), Buffer.alloc(1000))
    const s3 = new StatusServer({ config: { ...config, dataDir: dir } })
    const full = await s3.getStatus({ authenticated: true })
    assert.equal(full.storage.dataDir, 1000)
    assert.ok(full.process.rssBytes > 0 && full.process.uptimeSeconds >= 0)
    const an = await s3.getStatus({ anonymous: true })
    assert.equal(an.storage, undefined)
    assert.equal(an.process, undefined)
  })

  it('the full status keeps everything', async () => {
    const s = await ss.getStatus()
    assert.ok(s.system.osUptime >= 0)
    assert.equal(s.bridge.name, 'operator-label')
    assert.equal(s.bsvNode.peerList.length, 1)
  })

  it('discover entries carry only the public fields', async () => {
    const d = JSON.parse(await get('/discover'))
    assert.equal(d.count, 1)
    assert.deepEqual(Object.keys(d.bridges[0]).sort(), ['endpoint', 'meshId', 'pubkeyHex', 'statusUrl'])
  })
})

describe('long-unreachable flag in the mesh summary', () => {
  it('is present for the operator/full summary and absent from the anonymous (onion) summary', async () => {
    const PK = '02' + 'ab'.repeat(32)
    const gossipManager = { getDirectory: () => [], isLongUnreachable: (pk) => pk === PK, noteReachability () {}, lastAnnounceAt: null, lastAnnounceReach: 0 }
    const s2 = new StatusServer({ config, gossipManager, meshSummary: { filePath: null, isActive: () => true, getBridges: () => [] } })
    s2._meshSummary._entries.set('http://x.example:9333', { url: 'http://x.example:9333', name: null, pubkeyHex: PK, status: null, fetchedAt: 0, error: 'socks: general failure', errorAt: 1 })
    s2._meshSummary._entries.set('http://y.example:9333', { url: 'http://y.example:9333', name: null, pubkeyHex: '02' + 'cd'.repeat(32), status: null, fetchedAt: 0, error: 'timeout', errorAt: 1 })
    const full = await s2.buildMeshSummary({ authenticated: true })
    assert.deepEqual(full.bridges.map(b => b.longUnreachable), [true, false])
    const anon = await s2.buildMeshSummary({ anonymous: true })
    assert.equal(anon.bridges.length, 2)
    for (const b of anon.bridges) assert.equal('longUnreachable' in b, false)
    assert.ok(!JSON.stringify(anon).includes('longUnreachable'))
  })
})
