import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { DialBackoff, LogOnce } from '../lib/dial-backoff.js'

describe('DialBackoff', () => {
  it('skips until the retry time and doubles the delay up to the cap', () => {
    let t = 1000
    const b = new DialBackoff({ minMs: 60000, maxMs: 6 * 3600000, now: () => t })
    assert.equal(b.shouldSkip('ws://a'), false)
    assert.equal(b.recordFailure('ws://a'), 60000)
    assert.equal(b.shouldSkip('ws://a'), true)
    t += 60000
    assert.equal(b.shouldSkip('ws://a'), false)
    assert.equal(b.recordFailure('ws://a'), 120000)
    assert.equal(b.recordFailure('ws://a'), 240000)
    for (let i = 0; i < 20; i++) b.recordFailure('ws://a')
    assert.equal(b.recordFailure('ws://a'), 6 * 3600000)
    assert.equal(b.waitMs('ws://a'), 6 * 3600000)
  })
  it('a success clears the entry', () => {
    const b = new DialBackoff()
    b.recordFailure('ws://a'); b.recordFailure('ws://a')
    assert.equal(b.failures('ws://a'), 2)
    b.recordSuccess('ws://a')
    assert.equal(b.shouldSkip('ws://a'), false)
    assert.equal(b.size, 0)
    assert.equal(b.recordFailure('ws://a'), 60000)
  })
  it('stays bounded, dropping expired entries first and then the oldest', () => {
    let t = 0
    const b = new DialBackoff({ maxEntries: 3, now: () => t })
    b.recordFailure('ws://1'); t += 70000
    b.recordFailure('ws://2'); b.recordFailure('ws://3')
    b.recordFailure('ws://4') // ws://1 is expired and goes
    assert.equal(b.size, 3)
    assert.equal(b.failures('ws://1'), 0)
    b.recordFailure('ws://5')
    assert.equal(b.size, 3)
    assert.equal(b.failures('ws://2'), 0, 'oldest live entry dropped')
    for (let i = 0; i < 100; i++) b.recordFailure('ws://x' + i)
    assert.equal(b.size, 3)
  })
  it('LogOnce answers true only the first time and is bounded', () => {
    const l = new LogOnce(2)
    assert.equal(l.first('a'), true)
    assert.equal(l.first('a'), false)
    l.first('b'); l.first('c')
    assert.equal(l.first('a'), true, 'oldest key was evicted')
  })
})
