import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { Transaction, P2PKH, PrivateKey } from '@bsv/sdk'
import { StatusServer } from '../lib/status-server.js'
import { resolveLeafMode } from '../lib/personal-mode.js'
import { runUpdateEndpoint } from '../lib/actions.js'

const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'
const k = PrivateKey.fromRandom()
const config = { wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), endpoint: ONION }
const rawTx = (() => { const t = new Transaction(); t.addOutput({ lockingScript: new P2PKH().lock(k.toPublicKey().toAddress()), satoshis: 5 }); return t.toHex() })()

function mkServer ({ originProtect, dialPolicy }) {
  const calls = { p2p: 0 }
  const bsvNodeClient = { on () {}, connectedCount: 3, broadcastTxAndWait: async () => { calls.p2p++ }, getTx: async () => { calls.p2p++; throw new Error('x') } }
  const ss = new StatusServer({ config, bsvNodeClient, dialPolicy, originProtect })
  const srv = http.createServer((req, res) => ss.handleRestricted(req, res))
  return new Promise(resolve => srv.listen(0, '127.0.0.1', () => resolve({ ss, srv, calls, port: srv.address().port })))
}
function post (port, path, body) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, path, method: 'POST', headers: { 'Content-Type': 'application/json' } }, (res) => { let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve({ status: res.statusCode, body: b })) })
    r.on('error', reject); r.end(JSON.stringify(body))
  })
}
const arcOk = { ok: true, status: 200, json: async () => ({ txStatus: 'SEEN_ON_NETWORK' }), text: async () => '' }

describe('origin protection (onion-only)', () => {
  it('a restricted broadcast never touches BSV P2P and goes to the miner API through Tor', async () => {
    const torCalls = []
    const dialPolicy = { hasTor: true, mode: 'onion', torOnlyFetch: async (u) => { torCalls.push(u); return arcOk }, providerFetch: async () => { throw new Error('direct fetch used') } }
    const { srv, calls, port } = await mkServer({ originProtect: true, dialPolicy })
    const r = await post(port, '/api/broadcast', { rawTx })
    srv.close()
    assert.equal(r.status, 200, r.body)
    assert.equal(calls.p2p, 0, 'no P2P broadcast')
    assert.ok(torCalls.some(u => u.includes('arc.gorillapool.io')))
  })

  it('with no Tor route the restricted broadcast fails and nothing leaves directly', async () => {
    const { srv, calls, port } = await mkServer({ originProtect: true, dialPolicy: null })
    const r = await post(port, '/api/broadcast', { rawTx })
    srv.close()
    assert.equal(r.status, 502)
    assert.equal(calls.p2p, 0)
  })

  it('without origin protection the P2P path is still used (control)', async () => {
    const { srv, calls, port } = await mkServer({ originProtect: false, dialPolicy: null })
    const r = await post(port, '/api/broadcast', { rawTx })
    srv.close()
    assert.equal(r.status, 200, r.body)
    assert.equal(calls.p2p, 1)
  })

  it('onion-only leaves restricted broadcast off by default; meshStatus.broadcast overrides', () => {
    assert.equal(resolveLeafMode({ endpoint: ONION }).restrictedBroadcast, false)
    assert.equal(resolveLeafMode({ endpoint: ONION, meshStatus: { broadcast: true } }).restrictedBroadcast, true)
    assert.equal(resolveLeafMode({ endpoint: 'wss://b.example.com:8333' }).restrictedBroadcast, true)
  })

  it('update-endpoint with an onion record goes through Tor or is refused, never BSV P2P', async () => {
    const key = PrivateKey.fromRandom()
    const mk = (sats) => { const t = new Transaction(); t.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), satoshis: sats }); return { rawHex: t.toHex(), txid: t.id('hex') } }
    const bond = mk(1000000); const coin = mk(60000)
    const store = {
      getUnspentUtxos: async () => [{ txid: bond.txid, vout: 0, satoshis: 1000000 }, { txid: coin.txid, vout: 0, satoshis: 60000 }],
      getTx: async (id) => (id === bond.txid ? bond.rawHex : coin.rawHex)
    }
    const config = { wif: key.toWif(), pubkeyHex: key.toPublicKey().toString(), capabilities: ['tx_relay'], meshId: '70016', endpoint: ONION }
    {
      const stake = bond.txid
      const sent = []
      const r = await runUpdateEndpoint({ config, store, stakeTxid: stake, endpoint: ONION, endpoints: [], log () {}, dialPolicy: { hasTor: true }, torBroadcast: async (hex) => { sent.push(hex) } })
      assert.equal(r.broadcast, true)
      assert.equal(sent.length, 1)
      await assert.rejects(runUpdateEndpoint({ config, store, stakeTxid: stake, endpoint: ONION, endpoints: [], log () {}, dialPolicy: null }), /Tor/)
    }
  })
})
