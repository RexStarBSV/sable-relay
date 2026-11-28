import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { readdirSync, statSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { PrivateKey, Transaction, P2PKH } from '@bsv/sdk'
import { fetchRawTx } from '../lib/fetch-raw-tx.js'
import { acceptRecordVerified } from '../lib/registry-verify.js'
import { TxRelay } from '../lib/tx-relay.js'
import { StatusServer } from '../lib/status-server.js'
import { runDeregister, runSend } from '../lib/actions.js'

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..')

function entryPoints (dir, out = []) {
  for (const n of readdirSync(dir)) {
    if (n === 'node_modules' || n.startsWith('.')) continue
    const p = join(dir, n)
    if (statSync(p).isDirectory()) entryPoints(p, out)
    else if (/\.(js|mjs)$/.test(n)) out.push(p)
  }
  return out
}

describe('R3-B1: every source file parses', () => {
  it('node --check passes on every .js/.mjs under packages/* (cli.js included)', () => {
    const files = entryPoints(root)
    assert.ok(files.some(f => f.endsWith(join('bridge', 'cli.js'))))
    const bad = []
    for (const f of files) {
      const r = spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' })
      if (r.status !== 0) bad.push(`${f}: ${r.stderr.split('\n').find(l => /Error/.test(l))}`)
    }
    assert.deepEqual(bad, [])
  })
})

describe('R3-B1: explorer failures are "unavailable" in the bridge', () => {
  const noSleep = async () => {}
  const status = (code) => async () => ({ ok: false, status: code, headers: { get: () => null }, text: async () => '' })
  it('strict: a 429 is retried then throws; 404 is null; a timeout throws', async () => {
    let n = 0
    await assert.rejects(fetchRawTx('aa', { strict: true, sleep: noSleep, fetchImpl: async (...a) => { n++; return status(429)(...a) } }), /429/)
    assert.equal(n, 3)
    assert.equal(await fetchRawTx('aa', { strict: true, sleep: noSleep, fetchImpl: status(404) }), null)
    await assert.rejects(fetchRawTx('aa', { strict: true, sleep: noSleep, fetchImpl: async () => { throw new Error('timeout') } }), /timeout/)
  })
  it('not strict: returns null as before', async () => {
    assert.equal(await fetchRawTx('aa', { sleep: noSleep, fetchImpl: status(429) }), null)
  })
  it('a transient retry succeeds', async () => {
    let n = 0
    const f = async () => (++n < 2 ? status(503)() : { ok: true, status: 200, text: async () => 'beef' })
    assert.equal(await fetchRawTx('aa', { strict: true, sleep: noSleep, fetchImpl: f }), 'beef')
  })
  it('a 429 on the parent gives the unavailable verdict through acceptRecordVerified', async () => {
    const k = PrivateKey.fromRandom()
    const parent = new Transaction(); parent.addOutput({ lockingScript: new P2PKH().lock(k.toPublicKey().toAddress()), satoshis: 5000 })
    const { buildDeregistrationTx } = await import('@relay-federation/registry/lib/registration.js')
    const rawHex = parent.toHex()
    const rec = await buildDeregistrationTx({ wif: k.toWif(), utxos: [{ tx_hash: parent.id('hex'), tx_pos: 0, value: 5000, rawHex }], reason: 'x' })
    const tx = Transaction.fromHex(rec.txHex)
    const { decodePayload, extractOpReturnData } = await import('@relay-federation/registry/lib/cbor.js')
    const out = tx.outputs.find(o => o.satoshis === 0 && o.lockingScript.toHex().startsWith('006a'))
    const entry = decodePayload(extractOpReturnData(out.lockingScript).cborBytes)
    const v = await acceptRecordVerified(tx, entry, (id) => fetchRawTx(id, { strict: true, sleep: noSleep, fetchImpl: status(429) }))
    assert.deepEqual(v, { ok: false, reason: 'unavailable' })
  })
  it('rateLimit caps explorer lookups; strict then throws', async () => {
    let n = 0
    const f = async () => { n++; return status(404)() }
    for (let i = 0; i < 40; i++) { try { await fetchRawTx('aa', { strict: true, rateLimit: true, sleep: noSleep, fetchImpl: f }) } catch {} }
    assert.ok(n <= 30)
    await assert.rejects(fetchRawTx('aa', { strict: true, rateLimit: true, sleep: noSleep, fetchImpl: f }), /rate-limited/)
  })
})

describe('R3-S1: x402 lookup skips local-only txids', () => {
  it('a local-only tx is not served from the mempool as a receipt', async () => {
    const k = PrivateKey.fromRandom()
    const t = new Transaction(); t.addOutput({ lockingScript: new P2PKH().lock(k.toPublicKey().toAddress()), satoshis: 9 })
    const txid = t.id('hex')
    const pm = Object.assign(new EventEmitter(), { broadcast: () => 0, peers: new Map() })
    const relay = new TxRelay(pm, {})
    relay.broadcastTx(txid, t.toHex(), 'p2p-relay', { announce: false })
    const calls = []
    const ss = new StatusServer({
      config: { wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), x402: { enabled: true, payTo: k.toPublicKey().toAddress(), endpoints: { 'POST:/api/broadcast': 5 } } },
      store: { cleanupStaleClaims: async () => {} }, txRelay: relay,
      dialPolicy: { hasTor: false, mode: 'off', torOnlyFetch: async () => { throw new Error('no') } }
    })
    ss._fetchProvider = async (u) => { calls.push(u); return { ok: false, status: 404 } }
    assert.ok(ss._x402FetchTx, 'payment gate created')
    await assert.rejects(ss._x402FetchTx(txid), /WoC 404/)
    assert.equal(calls.length, 1, 'fell through to the provider, not the local mempool')
    // a tx known only to the mesh mempool is not payment evidence either
    const t2 = new Transaction(); t2.addOutput({ lockingScript: new P2PKH().lock(k.toPublicKey().toAddress()), satoshis: 11 })
    relay.broadcastTx(t2.id('hex'), t2.toHex(), 'broadcast')
    assert.ok(relay.mempool.has(t2.id('hex')))
    await assert.rejects(ss._x402FetchTx(t2.id('hex')), /WoC 404/)
    // control: a strong source (the provider) still resolves the proof
    ss._fetchProvider = async () => ({ ok: true, status: 200, json: async () => ({ txid: t2.id('hex'), vout: [{ value: 0.00000011, scriptPubKey: { hex: t2.outputs[0].lockingScript.toHex() } }] }), text: async () => '' })
    const got = await ss._x402FetchTx(t2.id('hex'))
    assert.ok(got.vout.length)
  })
})

describe('R2-M3 third trigger: no endpoint configured at all', () => {
  it('a wallet-only config is treated as onion: deregister and send use no direct P2P', async () => {
    const key = PrivateKey.fromRandom()
    const tx = new Transaction(); tx.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), satoshis: 3000000 })
    const store = { getUnspentUtxos: async () => [{ txid: tx.id('hex'), vout: 0, satoshis: 3000000 }], getTx: async () => tx.toHex(), spendUtxo: async () => {}, putTx: async () => {}, putUtxo: async () => {}, getBalance: async () => 1 }
    const config = { wif: key.toWif(), pubkeyHex: key.toPublicKey().toString(), capabilities: ['tx_relay'], meshId: '70016' }
    let p2p = 0
    const factory = () => { p2p++; throw new Error('P2P used') }
    await assert.rejects(runDeregister({ config, store, log: () => {}, dialPolicy: null, bsvClientFactory: factory }), /Not broadcast/)
    await assert.rejects(runSend({ config, store, toAddress: PrivateKey.fromRandom().toPublicKey().toAddress(), amount: 10000, log: () => {}, dialPolicy: null, bsvClientFactory: factory }), /Not broadcast/)
    assert.equal(p2p, 0)
  })
})
