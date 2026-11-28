import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { PrivateKey, Transaction, P2PKH, LockingScript, UnlockingScript, OP } from '@bsv/sdk'
import { buildRegistrationTx, buildDeregistrationTx } from '../lib/registration.js'
import { scanRegistry, parseRegistryTx, BEACON_ADDRESS } from '../lib/scanner.js'
import { BEACON_SATOSHIS } from '../lib/cbor.js'

const testKey = PrivateKey.fromRandom()
const testWif = testKey.toWif()
const fakeStakeTxid = new Uint8Array(32).fill(0xde)

// Parent transactions of the test records: served by the mock for /hex but not listed in the address history.
const sourceTxs = new Map()

function createFakeUtxo (privateKey, satoshis = 100000) {
  const address = privateKey.toPublicKey().toAddress()
  const p2pkh = new P2PKH()
  const fakeTx = new Transaction()
  fakeTx.addOutput({ lockingScript: p2pkh.lock(address), satoshis })
  sourceTxs.set(fakeTx.id('hex'), fakeTx.toHex())
  return { tx_hash: fakeTx.id('hex'), tx_pos: 0, value: satoshis, rawHex: fakeTx.toHex() }
}

/**
 * Create a mock SPV server that serves address history and raw tx hex.
 * Takes a map of txid → { rawHex, height }.
 */
function createMockServer (txMap) {
  const history = Object.entries(txMap).map(([txid, { height }]) => ({
    tx_hash: txid,
    height
  }))

  return http.createServer((req, res) => {
    if (req.url.includes('/api/address/') && req.url.endsWith('/history')) {
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify(history))
      return
    }

    const hexMatch = req.url.match(/\/api\/tx\/([a-f0-9]+)\/hex/)
    if (hexMatch) {
      const txid = hexMatch[1]
      const entry = txMap[txid] || (sourceTxs.has(txid) ? { rawHex: sourceTxs.get(txid) } : null)
      if (entry) {
        res.writeHead(200, { 'Content-Type': 'text/plain' })
        res.end(entry.rawHex)
      } else {
        res.writeHead(404)
        res.end('not found')
      }
      return
    }

    res.writeHead(404)
    res.end('not found')
  })
}

/** Start a server and return { server, baseUrl } */
async function startServer (txMap) {
  const server = createMockServer(txMap)
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const baseUrl = `http://127.0.0.1:${server.address().port}`
  return { server, baseUrl }
}

describe('Chain scanner', () => {
  let regTx, deregTx
  const servers = []

  beforeEach(async () => {
    const utxo1 = createFakeUtxo(testKey)
    regTx = await buildRegistrationTx({
      wif: testWif,
      utxos: [utxo1],
      endpoint: 'wss://bridge1.example.com:8333',
      capabilities: ['tx_relay', 'header_sync', 'broadcast', 'address_history'],
      versions: ['1.0'],
      networkVersion: '1.0',
      stakeTxid: fakeStakeTxid,
      meshId: 'indelible'
    })

    const utxo2 = createFakeUtxo(testKey)
    deregTx = await buildDeregistrationTx({
      wif: testWif,
      utxos: [utxo2],
      reason: 'shutdown'
    })
  })

  afterEach(() => {
    for (const s of servers) s.close()
    servers.length = 0
  })

  it('scans and returns registration entries sorted by height', async () => {
    const { server, baseUrl } = await startServer({
      [regTx.txid]: { rawHex: regTx.txHex, height: 842100 },
      [deregTx.txid]: { rawHex: deregTx.txHex, height: 842200 }
    })
    servers.push(server)

    const entries = await scanRegistry({ spvEndpoint: baseUrl, apiKey: 'test_key' })

    assert.equal(entries.length, 2, 'should find 2 entries')
    assert.equal(entries[0].txid, regTx.txid)
    assert.equal(entries[0].height, 842100)
    assert.equal(entries[0].entry.action, 'register')
    assert.equal(entries[0].entry.endpoint, 'wss://bridge1.example.com:8333')
    assert.equal(entries[0].entry.mesh_id, 'indelible')
    assert.equal(entries[1].txid, deregTx.txid)
    assert.equal(entries[1].height, 842200)
    assert.equal(entries[1].entry.action, 'deregister')
    assert.equal(entries[1].entry.reason, 'shutdown')
  })

  it('skips non-registry transactions gracefully', async () => {
    const p2pkh = new P2PKH()
    const plainTx = new Transaction()
    plainTx.addOutput({
      lockingScript: p2pkh.lock(testKey.toPublicKey().toAddress()),
      satoshis: 5000
    })

    const { server, baseUrl } = await startServer({
      [regTx.txid]: { rawHex: regTx.txHex, height: 842100 },
      [plainTx.id('hex')]: { rawHex: plainTx.toHex(), height: 842150 }
    })
    servers.push(server)

    const entries = await scanRegistry({ spvEndpoint: baseUrl, apiKey: 'test_key' })
    assert.equal(entries.length, 1, 'should only find the registration')
    assert.equal(entries[0].entry.action, 'register')
  })

  it('returns empty array when no registry txs exist', async () => {
    const emptyServer = http.createServer((req, res) => {
      if (req.url.includes('/history')) {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end('[]')
        return
      }
      res.writeHead(404)
      res.end()
    })
    await new Promise(resolve => emptyServer.listen(0, '127.0.0.1', resolve))
    servers.push(emptyServer)

    const entries = await scanRegistry({
      spvEndpoint: `http://127.0.0.1:${emptyServer.address().port}`,
      apiKey: 'test_key'
    })
    assert.equal(entries.length, 0)
  })

  it('beacon address is deterministic', () => {
    assert.equal(BEACON_ADDRESS, '1KhH4VshyN8PnzxbTSjiojcQbbABNSZyzR')
    assert.equal(BEACON_SATOSHIS, 100)
  })

  it('parseRegistryTx extracts registration from raw hex', async () => {
    const { server, baseUrl } = await startServer({
      [regTx.txid]: { rawHex: regTx.txHex, height: 842100 }
    })
    servers.push(server)

    const entry = await parseRegistryTx(baseUrl, 'test_key', regTx.txid)
    assert.ok(entry, 'should return a parsed entry')
    assert.equal(entry.action, 'register')
    assert.equal(entry.endpoint, 'wss://bridge1.example.com:8333')
    assert.deepEqual(entry.capabilities, ['tx_relay', 'header_sync', 'broadcast', 'address_history'])
  })

  it('parseRegistryTx extracts deregistration from raw hex', async () => {
    const { server, baseUrl } = await startServer({
      [deregTx.txid]: { rawHex: deregTx.txHex, height: 842200 }
    })
    servers.push(server)

    const entry = await parseRegistryTx(baseUrl, 'test_key', deregTx.txid)
    assert.ok(entry, 'should return a parsed entry')
    assert.equal(entry.action, 'deregister')
    assert.equal(entry.reason, 'shutdown')
  })
})

describe('Chain scanner: the full signature check (M4)', () => {
  const servers = []
  // fetchTxHex falls back to a public explorer when the SPV host lacks a tx; no test may reach it.
  const realFetch = globalThis.fetch
  beforeEach(() => { globalThis.fetch = (url, init) => String(url).startsWith('http://127.0.0.1') ? realFetch(url, init) : Promise.reject(new Error('network is off in tests')) })
  afterEach(() => { globalThis.fetch = realFetch; for (const s of servers) s.close(); servers.length = 0 })

  it('a record naming a key but spending an attacker-made OP_2DROP OP_1 output is ignored', async () => {
    const victim = PrivateKey.fromRandom()
    const fund = new Transaction()
    fund.addOutput({ lockingScript: new LockingScript([{ op: OP.OP_2DROP }, { op: OP.OP_1 }]), satoshis: 5000 })
    sourceTxs.set(fund.id('hex'), fund.toHex())
    // a real deregister for the victim key, built by the victim, gives us a correctly shaped record to copy
    const real = await buildDeregistrationTx({ wif: victim.toWif(), utxos: [createFakeUtxo(victim)], reason: 'x' })
    const copy = Transaction.fromHex(real.txHex)
    const fakeSig = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41]
    const forged = new Transaction()
    forged.addInput({ sourceTransaction: fund, sourceOutputIndex: 0, unlockingScript: new UnlockingScript([{ op: fakeSig.length, data: fakeSig }, { op: 33, data: [...victim.toPublicKey().encode(true)] }]) })
    for (const o of copy.outputs) forged.addOutput({ lockingScript: o.lockingScript, satoshis: o.satoshis })
    const hexTx = Transaction.fromHex(forged.toHex())
    const { server, baseUrl } = await startServer({ [hexTx.id('hex')]: { rawHex: hexTx.toHex(), height: 842300 } })
    servers.push(server)
    assert.equal(await parseRegistryTx(baseUrl, 'k', hexTx.id('hex')), null)
    assert.equal((await scanRegistry({ spvEndpoint: baseUrl, apiKey: 'k' })).length, 0)
  })

  it('a record whose parent cannot be fetched is ignored (and nothing leaves the machine)', async () => {
    const key = PrivateKey.fromRandom()
    const u = createFakeUtxo(key)
    const rec = await buildRegistrationTx({ wif: key.toWif(), utxos: [u], endpoint: 'wss://b.example.com:8333', capabilities: ['tx_relay'], versions: ['1.0'], networkVersion: '1.0', stakeTxid: fakeStakeTxid, meshId: 'x' })
    sourceTxs.delete(u.tx_hash)
    const { server, baseUrl } = await startServer({ [rec.txid]: { rawHex: rec.txHex, height: 842400 } })
    servers.push(server)
    // unavailable, not refused: the key's state is unknown (S8)
    await assert.rejects(parseRegistryTx(baseUrl, 'k', rec.txid), (e) => e.unavailableKey === key.toPublicKey().toString())
  })

  it('S8: an unverifiable newer record leaves the key unknown; the older record does not win', async () => {
    const key = PrivateKey.fromRandom()
    const u1 = createFakeUtxo(key)
    const older = await buildRegistrationTx({ wif: key.toWif(), utxos: [u1], endpoint: 'wss://old.example.org:8333', capabilities: ['tx_relay'], versions: ['1.0'], networkVersion: '1.0', stakeTxid: fakeStakeTxid, meshId: 'x' })
    const u2 = createFakeUtxo(key)
    const newer = await buildRegistrationTx({ wif: key.toWif(), utxos: [u2], endpoint: 'wss://new.example.org:8333', capabilities: ['tx_relay'], versions: ['1.0'], networkVersion: '1.0', stakeTxid: fakeStakeTxid, meshId: 'x' })
    sourceTxs.delete(u2.tx_hash) // the newer record's parent cannot be fetched
    const { server, baseUrl } = await startServer({
      [older.txid]: { rawHex: older.txHex, height: 842400 },
      [newer.txid]: { rawHex: newer.txHex, height: 842500 }
    })
    servers.push(server)
    const out = await scanRegistry({ spvEndpoint: baseUrl, apiKey: 'k' })
    assert.deepEqual(out.unknownKeys, [key.toPublicKey().toString()])
    assert.equal(out.length, 0, 'the older record is not used in place of the newer one')
  })
})

