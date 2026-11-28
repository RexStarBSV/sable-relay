import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { latestPerKey, compareRecords, recordEndpoints } from '../lib/registry-order.js'

const rec = (pubHex, action, timestamp, txid, extra = {}) => ({ pubHex, txid, entry: { action, timestamp, endpoint: 'ws://' + txid + '.example.org:8333', ...extra } })

function shuffle (arr, seed) {
  const a = [...arr]
  let s = seed
  for (let i = a.length - 1; i > 0; i--) {
    s = (s * 1103515245 + 12345) & 0x7fffffff
    const j = s % (i + 1)
    ;[a[i], a[j]] = [a[j], a[i]]
  }
  return a
}

describe('registry order', () => {
  const history = [
    rec('k1', 'register', 100, 'aa01'),
    rec('k1', 'register', 300, 'bb02'), // the superseding record
    rec('k1', 'register', 200, 'cc03'),
    rec('k2', 'register', 100, 'dd04'),
    rec('k2', 'deregister', 150, 'ee05'),
    rec('k3', 'deregister', 100, 'ff06'),
    rec('k3', 'register', 400, '9907')
  ]
  it('every shuffle of the same history gives the same winners', () => {
    const want = latestPerKey(history)
    assert.equal(want.get('k1').txid, 'bb02')
    assert.equal(want.get('k2').entry.action, 'deregister')
    assert.equal(want.get('k3').entry.action, 'register')
    for (let seed = 1; seed <= 50; seed++) {
      const got = latestPerKey(shuffle(history, seed))
      for (const k of ['k1', 'k2', 'k3']) assert.equal(got.get(k).txid, want.get(k).txid, `seed ${seed} key ${k}`)
    }
  })
  it('a deregister with an older timestamp does not remove a newer register', () => {
    const w = latestPerKey([rec('k', 'register', 500, 'r1'), rec('k', 'deregister', 400, 'd1')])
    assert.equal(w.get('k').entry.action, 'register')
    const w2 = latestPerKey([rec('k', 'deregister', 400, 'd1'), rec('k', 'register', 500, 'r1')])
    assert.equal(w2.get('k').entry.action, 'register')
  })
  it('ties go to the higher block height, then to the txid, deterministically', () => {
    const a = { ...rec('k', 'register', 10, 'aaaa'), height: 5 }
    const b = { ...rec('k', 'register', 10, 'bbbb'), height: 9 }
    assert.ok(compareRecords(b, a) > 0)
    assert.equal(latestPerKey([a, b]).get('k').txid, 'bbbb')
    const c = rec('k', 'register', 10, 'cccc'); const d = rec('k', 'register', 10, 'dddd')
    assert.equal(latestPerKey([c, d]).get('k').txid, 'dddd')
    assert.equal(latestPerKey([d, c]).get('k').txid, 'dddd')
  })
  it('a record without a usable timestamp loses to one with a timestamp', () => {
    const w = latestPerKey([rec('k', 'register', undefined, 'x1'), rec('k', 'register', 5, 'x2')])
    assert.equal(w.get('k').txid, 'x2')
  })
  it('recordEndpoints returns the optional list or nothing', () => {
    assert.deepEqual(recordEndpoints({ endpoints: ['ws://a:1', 5] }), ['ws://a:1'])
    assert.deepEqual(recordEndpoints({}), [])
    assert.deepEqual(recordEndpoints(null), [])
  })
})
