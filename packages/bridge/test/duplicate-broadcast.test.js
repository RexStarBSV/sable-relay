import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import * as core from '../lib/broadcast-core.js'

const TXID = 'ab'.repeat(32)
const job = { txid: TXID, rawHex: '00' }
const realFetch = globalThis.fetch
afterEach(() => { globalThis.fetch = realFetch; core.configureUpstream({}) })
const res = (status, body) => ({ ok: status < 300, status, json: async () => body, text: async () => JSON.stringify(body), clone () { return res(status, body) } })
const fast = { pollAttempts: 1, pollIntervalMs: 0 }
const ctx = { txRelay: null, bsvNodeClient: null }

// A mock upstream: arcPost answers the POST /v1/tx, arcGet the GET /v1/tx/:id, wocPost the WoC raw POST, wocGet GET /tx/hash/:id
const upstream = ({ arcPost, arcGet, wocPost, wocGet }) => async (u, init = {}) => {
  u = String(u)
  const post = init.method === 'POST'
  if (u.includes('arc.') && post) return arcPost ? arcPost() : res(503, {})
  if (u.includes('arc.')) return arcGet ? arcGet() : res(404, {})
  if (u.includes('/tx/raw') && post) return wocPost ? wocPost() : res(500, {})
  if (u.includes('/tx/hash/')) return wocGet ? wocGet() : res(404, {})
  return res(404, {})
}

describe('a duplicate answer is weak for payments (strongBroadcast)', () => {
  it('ARC "already in the mempool" is accepted only when GET /v1/tx shows a strong status for this txid', async () => {
    globalThis.fetch = upstream({ arcPost: () => res(200, { txid: TXID, txStatus: 'RECEIVED', extraInfo: 'Transaction already in the mempool' }), arcGet: () => res(200, { txStatus: 'SEEN_ON_NETWORK' }) })
    const r = await core.strongBroadcast(ctx, job, fast)
    assert.equal(r.accepted, true)
    assert.equal(r.arcStatus, 'SEEN_ON_NETWORK')
  })
  it('an orphan submitted once and then used as a payment is refused (ARC)', async () => {
    globalThis.fetch = upstream({ arcPost: () => res(200, { txid: TXID, txStatus: 'RECEIVED', detail: 'txn-already-known' }), arcGet: () => res(200, { txStatus: 'SEEN_IN_ORPHAN_MEMPOOL' }) })
    const r = await core.strongBroadcast(ctx, job, fast)
    assert.equal(r.accepted, false)
  })
  it('an orphan submitted once and then used as a payment is refused (WhatsOnChain "txn-already-known")', async () => {
    globalThis.fetch = upstream({ wocPost: () => res(400, { error: 'txn-already-known' }) })
    const r = await core.strongBroadcast(ctx, job, fast)
    assert.equal(r.accepted, false)
  })
  it('WhatsOnChain "already known" is accepted when the network really holds the tx', async () => {
    globalThis.fetch = upstream({ wocPost: () => res(400, { error: 'txn-already-in-mempool' }), wocGet: () => res(200, {}) })
    const r = await core.strongBroadcast(ctx, job, fast)
    assert.equal(r.accepted, true)
  })
  it('a dead status or a refusal HTTP code wins over a duplicate message', async () => {
    globalThis.fetch = upstream({ arcPost: () => res(200, { txid: TXID, txStatus: 'DOUBLE_SPEND_ATTEMPTED', extraInfo: 'Transaction already in the mempool' }) })
    assert.equal((await core.strongBroadcast(ctx, job, fast)).accepted, false)
    globalThis.fetch = upstream({ arcPost: () => res(466, { txid: TXID, detail: 'Transaction already in the mempool' }), wocPost: () => res(200, {}) })
    const r = await core.strongBroadcast(ctx, job, fast)
    assert.equal(r.accepted, false)
    assert.equal(r.refused, true)
  })
  it('a duplicate message about another txid is not a duplicate of this one', async () => {
    globalThis.fetch = upstream({ arcPost: () => res(200, { txid: 'cd'.repeat(32), txStatus: 'RECEIVED', extraInfo: 'Transaction already in the mempool' }) })
    const r = await core.strongBroadcast(ctx, job, fast)
    assert.equal(r.accepted, false)
  })
  it('the message is matched in known fields only, not anywhere in the body', async () => {
    globalThis.fetch = upstream({ arcPost: () => res(200, { txid: TXID, txStatus: 'RECEIVED', other: 'already in the mempool' }) })
    const out = await core.arcPostOutcome(res(200, { txid: TXID, txStatus: 'RECEIVED', other: 'already in the mempool' }), TXID)
    assert.equal(out.duplicate, undefined)
  })
})

describe('the operator /broadcast waterfall still counts a duplicate as success', () => {
  it('ARC duplicate, even behind an HTTP error code', async () => {
    globalThis.fetch = upstream({ arcPost: () => res(409, { txid: TXID, detail: 'Transaction already in the mempool' }) })
    const r = await core.runBroadcastWaterfall(ctx, job)
    assert.equal(r.confirmed, true)
  })
  it('WhatsOnChain duplicate', async () => {
    globalThis.fetch = upstream({ wocPost: () => res(400, { error: 'txn-already-known' }) })
    const r = await core.runBroadcastWaterfall(ctx, job)
    assert.equal(r.confirmed, true)
  })
})
