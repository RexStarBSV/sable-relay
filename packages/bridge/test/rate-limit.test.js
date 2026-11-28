import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { TokenBucket, KeyedTokenBucket, allowPerKey } from '../lib/rate-limit.js'

describe('TokenBucket', () => {
  it('grants up to capacity, then denies until refill', () => {
    const t0 = 1_000_000
    const b = new TokenBucket({ capacity: 3, refillPerSec: 1, now: t0 })
    assert.equal(b.take(1, t0), true)
    assert.equal(b.take(1, t0), true)
    assert.equal(b.take(1, t0), true)
    assert.equal(b.take(1, t0), false, 'capacity exhausted')
    assert.equal(b.take(1, t0 + 999), false, 'not enough time for a token')
    assert.equal(b.take(1, t0 + 1000), true, 'one token refilled after 1s')
  })

  it('never exceeds capacity on refill', () => {
    const t0 = 0
    const b = new TokenBucket({ capacity: 2, refillPerSec: 10, now: t0 })
    b.take(2, t0) // drain
    const ok = b.take(2, t0 + 100000) // long idle — should cap at capacity, not overflow
    assert.equal(ok, true)
    assert.equal(b.take(1, t0 + 100000), false, 'capped at capacity (2), not more')
  })
})

describe('KeyedTokenBucket', () => {
  it('tracks an independent bucket per key', () => {
    const t0 = 5_000_000
    const k = new KeyedTokenBucket({ capacity: 1, refillPerSec: 1 })
    assert.equal(k.take('a', 1, t0), true)
    assert.equal(k.take('a', 1, t0), false, 'key a exhausted')
    assert.equal(k.take('b', 1, t0), true, 'key b independent')
  })

  it('prune drops idle buckets', () => {
    const t0 = 0
    const k = new KeyedTokenBucket({ capacity: 1, refillPerSec: 1 })
    k.take('a', 1, t0)
    k.prune(1000, t0 + 5000)
    assert.equal(k._buckets.has('a'), false)
  })
})

describe('allowPerKey', () => {
  it('fires once per interval per key', () => {
    const s = new Map()
    const t0 = 100
    assert.equal(allowPerKey(s, 'x', 1000, t0), true)
    assert.equal(allowPerKey(s, 'x', 1000, t0 + 500), false)
    assert.equal(allowPerKey(s, 'x', 1000, t0 + 1000), true)
    assert.equal(allowPerKey(s, 'y', 1000, t0 + 500), true, 'distinct key independent')
  })
})
