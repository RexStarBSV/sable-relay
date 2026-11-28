import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { PrivateKey, Transaction, P2PKH } from '@bsv/sdk'
import { runRegister, runDeregister, runPublishReachability } from '../lib/actions.js'

const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'
const CLEAR = 'wss://relay.example.org:8333'

async function setup () {
  const key = PrivateKey.fromRandom()
  const tx = new Transaction()
  tx.addOutput({ lockingScript: new P2PKH().lock(key.toPublicKey().toAddress()), satoshis: 3000000 })
  const txid = tx.id('hex')
  const store = {
    getUnspentUtxos: async () => [{ txid, vout: 0, satoshis: 3000000 }],
    getTx: async () => tx.toHex(),
    spendUtxo: async () => {}, putTx: async () => {}, putUtxo: async () => {}, put: async () => {}, get: async () => null
  }
  const config = { wif: key.toWif(), pubkeyHex: key.toPublicKey().toString(), capabilities: ['tx_relay'], meshId: '70016' }
  return { key, store, config }
}

/** A P2P client that records use; any use in an onion test is a failure. */
function p2pSpy () {
  const used = { constructed: 0 }
  const factory = () => { used.constructed++; throw new Error('BSV P2P must not be used for an onion identity') }
  return { used, factory }
}

describe('M2: records that tie an onion to a key never go out over direct BSV P2P', () => {
  it('register with an onion endpoint sends stake bond and registration over Tor, not P2P', async () => {
    const { store, config } = await setup()
    const sent = []
    const spy = p2pSpy()
    const r = await runRegister({
      config: { ...config, endpoint: ONION }, store, log: () => {},
      dialPolicy: { hasTor: true }, torBroadcast: async (hex) => { sent.push(hex) }, bsvClientFactory: spy.factory
    })
    assert.equal(spy.used.constructed, 0)
    assert.equal(sent.length, 2, 'stake bond then registration')
    assert.equal(Transaction.fromHex(sent[0]).id('hex'), r.stakeTxid)
    assert.equal(Transaction.fromHex(sent[1]).id('hex'), r.registrationTxid)
  })

  it('a further onion endpoint also counts', async () => {
    const { store, config } = await setup()
    const sent = []
    const spy = p2pSpy()
    await runRegister({
      config: { ...config, endpoint: CLEAR, endpoints: [ONION] }, store, log: () => {},
      dialPolicy: { hasTor: true }, torBroadcast: async (hex) => { sent.push(hex) }, bsvClientFactory: spy.factory
    })
    assert.equal(spy.used.constructed, 0)
    assert.equal(sent.length, 2)
  })

  it('register with an onion endpoint and no Tor refuses, prints both transactions, uses no P2P', async () => {
    const { store, config } = await setup()
    const spy = p2pSpy()
    await assert.rejects(
      runRegister({ config: { ...config, endpoint: ONION }, store, log: () => {}, dialPolicy: null, bsvClientFactory: spy.factory }),
      (e) => /Not broadcast/.test(e.message) && /Stake bond transaction: [0-9a-f]{100,}/.test(e.message) && /Registration transaction: [0-9a-f]{100,}/.test(e.message)
    )
    assert.equal(spy.used.constructed, 0)
  })

  it('a failed Tor send of the registration says the bond already went out', async () => {
    const { store, config } = await setup()
    let n = 0
    await assert.rejects(
      runRegister({ config: { ...config, endpoint: ONION }, store, log: () => {}, dialPolicy: { hasTor: true }, torBroadcast: async () => { if (++n === 2) throw new Error('boom') }, bsvClientFactory: p2pSpy().factory }),
      /stake bond was already sent/i
    )
  })

  it('deregister from an onion identity goes over Tor only', async () => {
    const { store, config } = await setup()
    const sent = []
    const spy = p2pSpy()
    await runDeregister({ config: { ...config, endpoint: ONION }, store, log: () => {}, dialPolicy: { hasTor: true }, torBroadcast: async (h) => { sent.push(h) }, bsvClientFactory: spy.factory })
    assert.equal(spy.used.constructed, 0)
    assert.equal(sent.length, 1)
    await assert.rejects(runDeregister({ config: { ...config, endpoint: ONION }, store, log: () => {}, dialPolicy: null, bsvClientFactory: spy.factory }), /Not broadcast/)
    assert.equal(spy.used.constructed, 0)
  })

  it('publish-reachability from an onion identity goes over Tor only', async () => {
    const { store, config } = await setup()
    const spy = p2pSpy()
    await assert.rejects(runPublishReachability({ config: { ...config, endpoint: ONION }, store, token: 'a.b', log: () => {}, dialPolicy: null, bsvClientFactory: spy.factory }), /Not broadcast|token|reachab/i)
    assert.equal(spy.used.constructed, 0)
  })

  it('a clearnet-only identity still uses BSV P2P (control)', async () => {
    const { store, config } = await setup()
    const spy = p2pSpy()
    await assert.rejects(runRegister({ config: { ...config, endpoint: CLEAR }, store, log: () => {}, bsvClientFactory: spy.factory }), /must not be used/)
    assert.equal(spy.used.constructed, 1)
  })
})
