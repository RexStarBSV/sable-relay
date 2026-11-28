import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { PrivateKey, Transaction, P2PKH } from '@bsv/sdk'
import { buildUpdateEndpointTx, runUpdateEndpoint, runRegister } from '../lib/actions.js'
import { extractOpReturnData, decodePayload } from '@relay-federation/registry/lib/cbor.js'

const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'

async function fundedKey () {
  const key = PrivateKey.fromRandom()
  const addr = key.toPublicKey().toAddress()
  const mk = async (sats) => {
    const tx = new Transaction()
    tx.addOutput({ lockingScript: new P2PKH().lock(addr), satoshis: sats })
    return { rawHex: tx.toHex(), txid: tx.id('hex') }
  }
  return { key, mk }
}

function opReturnOf (txHex) {
  const tx = Transaction.fromHex(txHex)
  const out = tx.outputs.find(o => o.satoshis === 0 && o.lockingScript.toHex().startsWith('006a'))
  return decodePayload(extractOpReturnData(out.lockingScript).cborBytes)
}

describe('update-endpoint (build only, nothing is broadcast)', () => {
  it('writes a register record with the current stake txid and does not spend the bond output', async () => {
    const { key, mk } = await fundedKey()
    const bond = await mk(1000000) // stands in for the stake bond (output 0)
    const coin = await mk(50000)
    const utxos = [
      { tx_hash: bond.txid, tx_pos: 0, value: 1000000, rawHex: bond.rawHex },
      { tx_hash: coin.txid, tx_pos: 0, value: 50000, rawHex: coin.rawHex }
    ]
    const config = { wif: key.toWif(), capabilities: ['tx_relay'], meshId: '70016' }
    const r = await buildUpdateEndpointTx({ config, utxos, stakeTxid: bond.txid, endpoint: ONION, endpoints: ['wss://relay.example.org:8333'], timestamp: 1800000000 })
    const tx = Transaction.fromHex(r.txHex)
    const spent = tx.inputs.map(i => `${i.sourceTXID}:${i.sourceOutputIndex}`)
    assert.deepEqual(spent, [`${coin.txid}:0`], 'only the non-bond coin is an input')
    assert.deepEqual(r.inputs, [{ txid: coin.txid, vout: 0 }])
    const rec = opReturnOf(r.txHex)
    assert.equal(rec.action, 'register', 'an ordinary register record, no new action name')
    assert.equal(rec.endpoint, ONION)
    assert.deepEqual(rec.endpoints, ['wss://relay.example.org:8333'])
    assert.equal(Buffer.from(rec.stake_txid).toString('hex'), bond.txid)
    assert.equal(rec.timestamp, 1800000000)
  })

  it('refuses when only the bond is left, when the stake txid is unknown, and for private endpoints', async () => {
    const { key, mk } = await fundedKey()
    const bond = await mk(1000000)
    const config = { wif: key.toWif(), capabilities: ['tx_relay'], meshId: '70016' }
    const onlyBond = [{ tx_hash: bond.txid, tx_pos: 0, value: 1000000, rawHex: bond.rawHex }]
    await assert.rejects(buildUpdateEndpointTx({ config, utxos: onlyBond, stakeTxid: bond.txid, endpoint: ONION }), /No funds besides the stake bond/)
    const coin = await mk(50000)
    const withCoin = [...onlyBond, { tx_hash: coin.txid, tx_pos: 0, value: 50000, rawHex: coin.rawHex }]
    await assert.rejects(buildUpdateEndpointTx({ config, utxos: withCoin, stakeTxid: undefined, endpoint: ONION }), /stake bond txid is unknown/)
    for (const bad of ['ws://127.0.0.1:8333', 'ws://192.168.1.4:8333', 'ws://0.0.0.0:0', 'ws://abc.onion:8333']) {
      await assert.rejects(buildUpdateEndpointTx({ config, utxos: withCoin, stakeTxid: bond.txid, endpoint: bad }), /endpoint|onion|address/, bad)
    }
  })

  it('runUpdateEndpoint with broadcast false builds from the store and never touches the network', async () => {
    const { key, mk } = await fundedKey()
    const bond = await mk(1000000); const coin = await mk(60000)
    const store = {
      getUnspentUtxos: async () => [{ txid: bond.txid, vout: 0, satoshis: 1000000 }, { txid: coin.txid, vout: 0, satoshis: 60000 }],
      getTx: async (id) => (id === bond.txid ? bond.rawHex : coin.rawHex)
    }
    const logs = []
    const config = { wif: key.toWif(), pubkeyHex: key.toPublicKey().toString(), capabilities: ['tx_relay'], meshId: '70016', endpoint: ONION }
    const r = await runUpdateEndpoint({ config, store, stakeTxid: bond.txid, broadcast: false, log: (t, m) => logs.push(m) })
    assert.equal(r.broadcast, false)
    assert.match(r.txid, /^[0-9a-f]{64}$/)
    assert.equal(opReturnOf(r.txHex).endpoint, ONION)
    assert.ok(logs.some(l => /not broadcast/.test(l)))
  })
})

describe('register guard', () => {
  it('refuses a private or template endpoint before any bond is built (store is never read)', async () => {
    const store = { getUnspentUtxos: async () => { throw new Error('store must not be read') } }
    for (const endpoint of ['ws://your-bridge-ip:8333', 'ws://127.0.0.1:8333', 'ws://10.0.0.5:8333', 'ws://0.0.0.0:0', 'ws://leaf.invalid:8333']) {
      await assert.rejects(runRegister({ config: { endpoint, capabilities: [], meshId: 'x', pubkeyHex: 'p' }, store, log: () => {} }), /endpoint|address|template/, endpoint)
    }
    await assert.rejects(runRegister({ config: { capabilities: [], meshId: 'x', pubkeyHex: 'p' }, store, log: () => {} }), /No endpoint to register/)
  })
})
