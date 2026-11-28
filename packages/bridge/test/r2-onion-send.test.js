import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { PrivateKey, Transaction, P2PKH } from '@bsv/sdk'
import { runSend, runDeregister, runPublishReachability, identityIsOnion } from '../lib/actions.js'

const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'

function setup () {
  const key = PrivateKey.fromRandom()
  const tx = new Transaction()
  tx.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), satoshis: 3000000 })
  const txid = tx.id('hex')
  const spent = []
  const store = {
    getUnspentUtxos: async () => [{ txid, vout: 0, satoshis: 3000000 }],
    getTx: async () => tx.toHex(),
    spendUtxo: async (...a) => { spent.push(a) }, putTx: async () => {}, putUtxo: async () => {}, put: async () => {}, get: async () => null,
    getBalance: async () => 1
  }
  const config = { wif: key.toWif(), pubkeyHex: key.toPublicKey().toString(), capabilities: ['tx_relay'], meshId: '70016' }
  return { key, store, config, spent }
}
const spyFactory = () => { const u = { n: 0 }; return { u, f: () => { u.n++; throw new Error('P2P used') } } }
const dest = () => PrivateKey.fromRandom().toPublicKey().toAddress()

describe('R2-M2: send from an onion identity', () => {
  it('goes over Tor only, marks UTXOs spent after acceptance', async () => {
    const { store, config, spent } = setup(); const sp = spyFactory(); const sent = []
    await runSend({ config: { ...config, endpoint: ONION }, store, toAddress: dest(), amount: 10000, log: () => {}, dialPolicy: { hasTor: true }, torBroadcast: async (h) => { sent.push(h) }, bsvClientFactory: sp.f })
    assert.equal(sp.u.n, 0)
    assert.equal(sent.length, 1)
    assert.equal(spent.length, 1)
  })
  it('without Tor refuses, prints the hex, spends nothing', async () => {
    const { store, config, spent } = setup(); const sp = spyFactory()
    await assert.rejects(runSend({ config: { ...config, endpoint: ONION }, store, toAddress: dest(), amount: 10000, log: () => {}, dialPolicy: null, bsvClientFactory: sp.f }), /Not broadcast.*Payment transaction: [0-9a-f]{100,}/)
    assert.equal(sp.u.n, 0)
    assert.equal(spent.length, 0)
  })
  it('a failed Tor send leaves the UTXOs unspent', async () => {
    const { store, config, spent } = setup()
    await assert.rejects(runSend({ config: { ...config, endpoint: ONION }, store, toAddress: dest(), amount: 10000, log: () => {}, dialPolicy: { hasTor: true }, torBroadcast: async () => { throw new Error('boom') } }), /Not broadcast/)
    assert.equal(spent.length, 0)
  })
})

describe('R2-M3: onion detection fails closed', () => {
  const missing = { onion: { hostnameFile: '/nonexistent/hs/hostname' } }
  it('hostnameFile set but unreadable counts as onion', () => {
    assert.equal(identityIsOnion(missing), true)
    assert.equal(identityIsOnion({ endpoint: 'wss://a.example.org:8333' }), false)
    assert.equal(identityIsOnion({ endpoint: 'wss://a.example.org:8333', endpoints: [ONION] }), true)
    assert.equal(identityIsOnion({ endpoint: 'wss://a.example.org:8333' }, [ONION]), true)
  })
  it('deregister and publish-reachability with a missing hostname file use no direct P2P', async () => {
    for (const run of [runDeregister, runPublishReachability]) {
      const { store, config } = setup(); const sp = spyFactory()
      await assert.rejects(run({ config: { ...config, ...missing }, store, token: 'a.b', log: () => {}, dialPolicy: null, bsvClientFactory: sp.f }), /Not broadcast/)
      assert.equal(sp.u.n, 0)
    }
  })
})
