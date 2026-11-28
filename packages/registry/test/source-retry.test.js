import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { retryingSource } from '../lib/record-verify.js'

const noSleep = () => Promise.resolve()

describe('S8: parent fetch retry', () => {
  it('retries a transient failure and returns the hex', async () => {
    let n = 0
    const get = retryingSource(async () => { if (++n < 3) throw new Error('429'); return 'aa' }, { sleep: noSleep })
    assert.equal(await get('x'), 'aa')
    assert.equal(n, 3)
  })
  it('gives up after the bounded attempts and throws (unknown, not absent)', async () => {
    let n = 0
    const get = retryingSource(async () => { n++; throw new Error('timeout') }, { attempts: 3, sleep: noSleep })
    await assert.rejects(get('x'), /timeout/)
    assert.equal(n, 3)
  })
  it('a definite not-found is null at once, no retry', async () => {
    let n = 0
    const get = retryingSource(async () => { n++; throw new Error('404') }, { isNotFound: e => /404/.test(e.message), sleep: noSleep })
    assert.equal(await get('x'), null)
    assert.equal(n, 1)
  })
})
