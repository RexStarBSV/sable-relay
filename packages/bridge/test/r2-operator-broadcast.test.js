import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { Transaction, P2PKH, PrivateKey } from '@bsv/sdk'
import { StatusServer } from '../lib/status-server.js'

const k = PrivateKey.fromRandom()
const config = { wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), endpoint: 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333', statusSecret: 's3' }
const rawHex = (() => { const t = new Transaction(); t.addOutput({ lockingScript: new P2PKH().lock(k.toPublicKey().toAddress()), satoshis: 7 }); return t.toHex() })()
const arcOk = { ok: true, status: 200, json: async () => ({ txStatus: 'SEEN_ON_NETWORK' }), text: async () => '' }

async function run (path, { originProtect, dialPolicy }) {
  const calls = { p2p: 0, direct: 0 }
  const bsvNodeClient = { on () {}, connectedCount: 3, broadcastTxAndWait: async () => { calls.p2p++ }, getTx: async () => { throw new Error('x') } }
  const ss = new StatusServer({ config, bsvNodeClient, dialPolicy, originProtect })
  const srv = http.createServer((req, res) => ss._handleRequest(req, res))
  await new Promise(r => srv.listen(0, '127.0.0.1', r))
  const status = await new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: srv.address().port, path, method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer s3' } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)) })
    r.on('error', reject); r.end(JSON.stringify({ rawHex, rawTx: rawHex }))
  })
  srv.close()
  return { calls, status }
}

describe('S7: operator broadcast on an onion-only bridge uses one path, Tor', () => {
  for (const path of ['/broadcast', '/api/broadcast']) {
    it(`${path}: no P2P push, miner API through Tor`, async () => {
      const tor = []
      const dialPolicy = { hasTor: true, mode: 'all', torOnlyFetch: async (u) => { tor.push(u); return arcOk }, providerFetch: async () => { throw new Error('direct') } }
      const r = await run(path, { originProtect: true, dialPolicy })
      assert.equal(r.status, 200)
      assert.equal(r.calls.p2p, 0)
      assert.ok(tor.some(u => u.includes('arc.gorillapool.io')))
    })
  }
  it('control: not onion-only keeps P2P', async () => {
    const r = await run('/broadcast', { originProtect: false, dialPolicy: null })
    assert.equal(r.calls.p2p, 1)
  })
})
