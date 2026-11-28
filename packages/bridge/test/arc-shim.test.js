import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { Transaction } from '@bsv/sdk'
import { mapSendError, statusFromVerbose, decodeBody, createShim } from './regtest/arc-shim.js'
import { buildPayment } from './helpers/pay-fixtures.js'

describe('regtest ARC shim: status mapping', () => {
  it('benign node answers are never refusals', () => {
    assert.equal(mapSendError('258: txn-already-known'), 'SEEN_ON_NETWORK')
    assert.equal(mapSendError('txn-already-in-mempool'), 'SEEN_ON_NETWORK')
    assert.equal(mapSendError('transaction already in block chain'), 'MINED')
  })
  it('conflicts and missing inputs are DOUBLE_SPEND_ATTEMPTED, anything else REJECTED', () => {
    assert.equal(mapSendError('txn-mempool-conflict'), 'DOUBLE_SPEND_ATTEMPTED')
    assert.equal(mapSendError('Missing inputs'), 'DOUBLE_SPEND_ATTEMPTED')
    assert.equal(mapSendError('mandatory-script-verify-flag-failed'), 'REJECTED')
    assert.equal(mapSendError(''), 'REJECTED')
  })
  it('getrawtransaction verbose: confirmed is MINED, otherwise SEEN_ON_NETWORK, missing is null', () => {
    assert.equal(statusFromVerbose({ confirmations: 3 }), 'MINED')
    assert.equal(statusFromVerbose({ blockhash: 'ab' }), 'MINED')
    assert.equal(statusFromVerbose({}), 'SEEN_ON_NETWORK')
    assert.equal(statusFromVerbose(null), null)
  })
})

describe('regtest ARC shim: bodies and calls', () => {
  it('raw, JSON and BEEF bodies decode; BEEF sends unmined parents first, subject last', async () => {
    const p = await buildPayment({ sats: 1000 })
    const raw = decodeBody(Buffer.from(p.tx.toHex(), 'hex'))
    assert.equal(raw.kind, 'raw')
    assert.equal(raw.hexes[0].txid, p.txid)
    const json = decodeBody(Buffer.from(JSON.stringify({ rawTx: p.tx.toHex() })), 'application/json')
    assert.equal(json.hexes[0].txid, p.txid)
    // a BEEF carrying an unmined parent
    const parent = new Transaction()
    parent.addOutput({ lockingScript: p.tx.outputs[0].lockingScript, satoshis: 5000 })
    const child = new Transaction()
    child.addInput({ sourceTransaction: parent, sourceOutputIndex: 0, unlockingScript: p.tx.outputs[0].lockingScript })
    child.addOutput({ lockingScript: p.tx.outputs[0].lockingScript, satoshis: 4000 })
    const beef = decodeBody(Buffer.from(child.toBEEF()))
    assert.equal(beef.kind, 'beef')
    assert.deepEqual(beef.hexes.map(h => h.txid), [parent.id('hex'), child.id('hex')])
  })
  it('POST sends parents first and answers for the subject; already known becomes SEEN, already mined MINED', async () => {
    const parent = new Transaction()
    parent.addOutput({ lockingScript: new Transaction().outputs[0]?.lockingScript || (await buildPayment({ sats: 1000 })).tx.outputs[0].lockingScript, satoshis: 5000 })
    const child = new Transaction()
    child.addInput({ sourceTransaction: parent, sourceOutputIndex: 0, unlockingScript: parent.outputs[0].lockingScript })
    child.addOutput({ lockingScript: parent.outputs[0].lockingScript, satoshis: 4000 })
    const sent = []
    let mode = 'ok'
    const rpc = async (m, params) => {
      if (m === 'sendrawtransaction') {
        sent.push(Transaction.fromHex(params[0]).id('hex'))
        if (mode === 'known') throw new Error('txn-already-known')
        if (mode === 'mined') throw new Error('transaction already in block chain')
        return 'x'
      }
      if (m === 'getrawtransaction') return mode === 'mined' ? { confirmations: 2 } : { confirmations: 0 }
      throw new Error('?')
    }
    const { post } = createShim({ rpc })
    const buf = Buffer.from(child.toBEEF())
    let r = await post(buf, 'application/octet-stream')
    assert.deepEqual(sent, [parent.id('hex'), child.id('hex')])
    assert.deepEqual([r.http, r.body.txid, r.body.txStatus], [200, child.id('hex'), 'SEEN_ON_NETWORK'])
    mode = 'known'
    assert.equal((await post(buf, '')).body.txStatus, 'SEEN_ON_NETWORK')
    mode = 'mined'
    assert.equal((await post(buf, '')).body.txStatus, 'MINED')
  })
  it('a node refusal for a spent coin is DOUBLE_SPEND_ATTEMPTED; weak mode answers SENT_TO_NETWORK first; raw460 answers 460 to a raw body', async () => {
    const p = await buildPayment({ sats: 1000 })
    const raw = Buffer.from(p.tx.toHex(), 'hex')
    const spent = createShim({ rpc: async () => { throw new Error('txn-mempool-conflict') } })
    assert.equal((await spent.post(raw, '')).body.txStatus, 'DOUBLE_SPEND_ATTEMPTED')
    const weak = createShim({ rpc: async () => 'ok', weak: true })
    assert.equal((await weak.post(raw, '')).body.txStatus, 'SENT_TO_NETWORK')
    assert.equal((await weak.post(raw, '')).body.txStatus, 'SEEN_ON_NETWORK')
    const r460 = createShim({ rpc: async () => 'ok', raw460: true })
    assert.equal((await r460.post(raw, '')).http, 460)
  })
  it('GET maps getrawtransaction: mined, mempool, and 404', async () => {
    let v = { confirmations: 1 }
    const { get } = createShim({ rpc: async () => { if (!v) throw new Error('No such mempool or blockchain transaction'); return v } })
    assert.equal((await get('ab'.repeat(32))).body.txStatus, 'MINED')
    v = { confirmations: 0 }
    assert.equal((await get('ab'.repeat(32))).body.txStatus, 'SEEN_ON_NETWORK')
    v = null
    assert.equal((await get('ab'.repeat(32))).http, 404)
  })
})

describe('regtest ARC shim: round 4 (step 18 findings)', () => {
  it('"Transaction already in the mempool" and "txn-already-in-mempool" are SEEN_ON_NETWORK', () => {
    assert.equal(mapSendError('Transaction already in the mempool'), 'SEEN_ON_NETWORK')
    assert.equal(mapSendError('txn-already-in-mempool'), 'SEEN_ON_NETWORK')
    assert.equal(mapSendError('257: txn-already-known'), 'SEEN_ON_NETWORK')
  })
  it('decodeBody parses Atomic BEEF (subject last, unmined parents first)', async () => {
    const lock = (await buildPayment({ sats: 1000 })).tx.outputs[0].lockingScript
    const parent = new Transaction()
    parent.addOutput({ lockingScript: lock, satoshis: 5000 })
    const child = new Transaction()
    child.addInput({ sourceTransaction: parent, sourceOutputIndex: 0, unlockingScript: lock })
    child.addOutput({ lockingScript: lock, satoshis: 4000 })
    const d = decodeBody(Buffer.from(child.toAtomicBEEF()))
    assert.equal(d.kind, 'beef')
    assert.deepEqual(d.hexes.map(h => h.txid), [parent.id('hex'), child.id('hex')])
  })
  it('a txid listed in deadTxids answers GET DOUBLE_SPEND_ATTEMPTED when the node does not have it and an input is spent', async () => {
    const dead = 'de'.repeat(32)
    const calls = []
    const rpc = async (m, params) => { calls.push(m); throw new Error('No such mempool or blockchain transaction') }
    const { get } = createShim({ rpc, deadTxids: new Set([dead]) })
    const r = await get(dead)
    assert.deepEqual([r.http, r.body.txStatus], [200, 'DOUBLE_SPEND_ATTEMPTED'])
    assert.equal((await get('ab'.repeat(32))).http, 404) // not listed: unknown
  })
  it('a listed txid the node DOES have is not reported dead', async () => {
    const id = 'de'.repeat(32)
    const { get } = createShim({ rpc: async () => ({ confirmations: 1 }), deadTxids: new Set([id]) })
    assert.equal((await get(id)).body.txStatus, 'MINED')
  })
})

describe('regtest ARC shim: a posted transaction whose input is spent elsewhere is reported dead without a list', () => {
  it('GET answers DOUBLE_SPEND_ATTEMPTED after a refused POST when the input is gone and its parent is on the node', async () => {
    const p = await buildPayment({ sats: 1000 })
    const prev = p.tx.inputs[0].sourceTransaction.id('hex')
    const rpc = async (m, params) => {
      if (m === 'sendrawtransaction') throw new Error('Missing inputs')
      if (m === 'getrawtransaction') { if (params[0] === prev) return { confirmations: 5 }; throw new Error('No such mempool or blockchain transaction') }
      if (m === 'gettxout') return null // spent
      throw new Error('?')
    }
    const { post, get } = createShim({ rpc })
    assert.equal((await post(Buffer.from(p.tx.toHex(), 'hex'), '')).body.txStatus, 'DOUBLE_SPEND_ATTEMPTED')
    assert.equal((await get(p.txid)).body.txStatus, 'DOUBLE_SPEND_ATTEMPTED')
    assert.equal((await get('ab'.repeat(32))).http, 404)
  })
})
