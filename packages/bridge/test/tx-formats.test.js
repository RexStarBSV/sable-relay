import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { Transaction, Beef } from '@bsv/sdk'

const BEEF_V2 = 4022206466
import { classifyTxBytes, parseSubmission, SubmissionError, MAX_BEEF_TXS } from '../lib/tx-formats.js'
import { chainFixture } from './helpers/block-fixtures.js'

const buf = (hexOrArr) => Buffer.from(hexOrArr, typeof hexOrArr === 'string' ? 'hex' : undefined)

describe('tx-formats', async () => {
  const fx = await chainFixture()
  const childId = fx.child.id('hex')

  it('classifies each encoding by its first bytes', () => {
    assert.equal(classifyTxBytes(buf(fx.child.toHex())), 'raw')
    assert.equal(classifyTxBytes(buf(fx.child.toHexEF())), 'ef')
    assert.equal(classifyTxBytes(buf(fx.child.toBEEF())), 'beef')
    assert.equal(classifyTxBytes(buf(fx.child.toAtomicBEEF())), 'atomic-beef')
    assert.equal(classifyTxBytes(Buffer.from('0200beef', 'hex')), 'beef')
    assert.equal(classifyTxBytes(Buffer.alloc(2)), 'raw')
  })

  it('raw: txid from the bytes', () => {
    const r = parseSubmission(buf(fx.child.toHex()))
    assert.equal(r.format, 'raw')
    assert.equal(r.txid, childId)
    assert.equal(r.rawHex, fx.child.toHex())
    assert.deepEqual(r.ancestors, [])
  })

  it('EF: converts to the raw form and the same txid, and keeps the original bytes', () => {
    const ef = buf(fx.child.toHexEF())
    const r = parseSubmission(ef)
    assert.equal(r.format, 'ef')
    assert.equal(r.txid, childId)
    assert.equal(r.rawHex, fx.child.toHex())
    assert.ok(r.originalBytes.equals(ef))
  })

  it('BEEF: subject is the last transaction, the unmined ancestor is listed, the mined one is not', () => {
    const r = parseSubmission(buf(fx.child.toBEEF()))
    assert.equal(r.format, 'beef')
    assert.equal(r.txid, childId)
    assert.equal(r.rawHex, fx.child.toHex())
    assert.deepEqual(r.ancestors.map(a => a.txid), [fx.parent.id('hex')])
    assert.equal(r.ancestors[0].rawHex, fx.parent.toHex())
  })

  it('Atomic BEEF: subject comes from the header txid', () => {
    const r = parseSubmission(buf(fx.child.toAtomicBEEF()))
    assert.equal(r.format, 'atomic-beef')
    assert.equal(r.txid, childId)
    assert.equal(r.ancestors.length, 1)
  })

  it('refuses garbage with the right error code', () => {
    const bad = (b, code) => assert.throws(() => parseSubmission(b), (e) => e instanceof SubmissionError && e.code === code)
    bad(Buffer.from('deadbeef', 'hex'), 'MALFORMED')
    bad(Buffer.alloc(0), 'MALFORMED')
    bad(buf(fx.child.toHex() + '00'), 'MALFORMED') // trailing byte
    bad(buf(fx.child.toHex()).subarray(0, 30), 'MALFORMED')
    const ef = buf(fx.child.toHexEF())
    bad(ef.subarray(0, ef.length - 5), 'MALFORMED')
    bad(Buffer.from('0100beef', 'hex'), 'INVALID_BEEF')
    const beef = buf(fx.child.toBEEF())
    bad(beef.subarray(0, beef.length - 7), 'INVALID_BEEF')
  })

  it('Atomic BEEF whose header names a transaction it does not hold is refused', () => {
    const a = buf(fx.child.toAtomicBEEF())
    a[5] ^= 0xff
    assert.throws(() => parseSubmission(a), { code: 'INVALID_BEEF' })
  })

  it('a BEEF whose subject has no proof and no mined ancestry fails the structure check, and parses with structure off', () => {
    const child = Transaction.fromHex(fx.child.toHex())
    const beef = new Beef(BEEF_V2)
    beef.mergeRawTx(Array.from(buf(fx.child.toHex())))
    const bytes = buf(beef.toBinary())
    assert.throws(() => parseSubmission(bytes), { code: 'INVALID_BEEF' })
    const r = parseSubmission(bytes, { structure: false })
    assert.equal(r.txid, childId)
    assert.ok(child)
  })

  it('refuses a BEEF with more than the transaction cap', () => {
    assert.ok(MAX_BEEF_TXS >= 3)
    assert.throws(() => parseSubmission(buf(fx.child.toBEEF()), { maxBeefTxs: 2 }), { code: 'INVALID_BEEF' })
  })
})
