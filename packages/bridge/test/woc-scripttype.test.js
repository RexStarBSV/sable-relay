import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { PrivateKey, P2PKH } from '@bsv/sdk'
import { StatusServer } from '../lib/status-server.js'

let portCounter = 19733

describe('WoC scriptType entries are not served as P2PKH', () => {
  let server
  afterEach(async () => {
    if (server) { await server.stop(); server = null }
  })

  it('GET /utxos/:address returns only the P2PKH entries with the P2PKH scriptHex', async () => {
    const address = PrivateKey.fromRandom().toPublicKey().toAddress()
    const p2pkh = new P2PKH().lock(address).toHex()
    const hash = createHash('sha256').update(Buffer.from(p2pkh, 'hex')).digest()
    const t = (n) => String(n).repeat(64)
    const woc = [
      { tx_hash: t(1), tx_pos: 0, value: 1000, height: 900 },
      { tx_hash: t(2), tx_pos: 1, value: 2000, height: 800, script: 'ab'.repeat(32), scriptType: 'pubkey' },
      { tx_hash: t(3), tx_pos: 2, value: 3000, height: 950, script: hash.toString('hex') },
      { tx_hash: t(4), tx_pos: 0, value: 4000, height: 700, script: 'cd'.repeat(32), scriptType: 'multisig' },
      { tx_hash: t(5), tx_pos: 3, value: 5000, height: 100, script: Buffer.from(hash).reverse().toString('hex') },
      { tx_hash: t(6), tx_pos: 4, value: 6000, height: 50, script: 'ef'.repeat(32) }
    ]
    const port = portCounter++
    server = new StatusServer({ port, config: { pubkeyHex: 'aa'.repeat(33), meshId: '70016' } })
    server._fetchProvider = async () => ({ ok: true, status: 200, json: async () => woc })
    await server.start()
    const res = await fetch(`http://127.0.0.1:${port}/utxos/${address}`)
    assert.equal(res.status, 200)
    const out = await res.json()
    assert.deepEqual(out.map(u => u.txid).sort(), [t(1), t(3), t(5)].sort())
    for (const u of out) assert.equal(u.scriptHex, p2pkh)
    assert.deepEqual(out.map(u => u.satoshis).sort((a, b) => a - b), [1000, 3000, 5000])
  })

  it('a reply holding only non-P2PKH entries yields an empty list', async () => {
    const address = PrivateKey.fromRandom().toPublicKey().toAddress()
    const port = portCounter++
    server = new StatusServer({ port, config: { pubkeyHex: 'aa'.repeat(33), meshId: '70016' } })
    server._fetchProvider = async () => ({ ok: true, status: 200, json: async () => [{ tx_hash: '1'.repeat(64), tx_pos: 0, value: 9, scriptType: 'multisig', script: 'ab'.repeat(32) }] })
    await server.start()
    const res = await fetch(`http://127.0.0.1:${port}/utxos/${address}`)
    assert.deepEqual(await res.json(), [])
  })
})
