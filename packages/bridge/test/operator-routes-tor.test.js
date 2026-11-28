import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { PrivateKey, Transaction, P2PKH } from '@bsv/sdk'
import { StatusServer } from '../lib/status-server.js'

const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'
const key = PrivateKey.fromRandom()
const fund = new Transaction()
fund.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), satoshis: 3000000 })
const bondish = new Transaction()
bondish.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), satoshis: 1000000 })
const store = {
  getUnspentUtxos: async () => [{ txid: fund.id('hex'), vout: 0, satoshis: 3000000 }],
  getTx: async () => fund.toHex()
}
const config = { wif: key.toWif(), pubkeyHex: key.toPublicKey().toString(), endpoint: ONION, capabilities: ['tx_relay'], meshId: '70016', statusSecret: 's3cret' }
const torCalls = []
const dialPolicy = {
  hasTor: true,
  mode: 'all',
  torOnlyFetch: async (u, init) => { torCalls.push({ u, init }); return { ok: true, status: 200, json: async () => ({ txStatus: 'SEEN_ON_NETWORK' }) } }
}
const ss = new StatusServer({ config, store, dialPolicy })
const srv = http.createServer((req, res) => ss._handleRequest(req, res))
await new Promise(r => srv.listen(0, '127.0.0.1', r))
const port = srv.address().port
after(() => srv.close())
const post = (path, body) => new Promise((resolve, reject) => {
  const r = http.request({ host: '127.0.0.1', port, path, method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer s3cret' } }, (res) => { let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(b || '{}') })) })
  r.on('error', reject); r.end(JSON.stringify(body))
})
const get = (path) => new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port, path, headers: { Authorization: 'Bearer s3cret' } }, (res) => { let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve(b)) }).on('error', reject))
async function settle (jobId) {
  for (let i = 0; i < 50; i++) {
    const j = ss._jobs.get(jobId)
    if (j && j.done) return j
    await new Promise(r => setTimeout(r, 20))
  }
  throw new Error('job did not finish')
}

describe('operator routes hand the dial policy to the actions', () => {
  it('POST /update-endpoint with an onion record goes over Tor (S2)', async () => {
    torCalls.length = 0
    const r = await post('/update-endpoint', { stakeTxid: bondish.id('hex') })
    assert.equal(r.status, 202)
    const job = await settle(r.body.jobId)
    assert.equal(job.status, 'completed', JSON.stringify(job.events.at(-1)))
    assert.equal(torCalls.length, 1)
  })

  it('POST /register with an onion endpoint goes over Tor, stake bond then registration (M2)', async () => {
    torCalls.length = 0
    const r = await post('/register', {})
    assert.equal(r.status, 202)
    const job = await settle(r.body.jobId)
    assert.equal(job.status, 'completed', JSON.stringify(job.events.at(-1)))
    assert.equal(torCalls.length, 2)
  })

  it('POST /deregister with an onion identity goes over Tor (M2)', async () => {
    torCalls.length = 0
    const r = await post('/deregister', {})
    const job = await settle(r.body.jobId)
    assert.equal(job.status, 'completed', JSON.stringify(job.events.at(-1)))
    assert.equal(torCalls.length, 1)
  })
})
