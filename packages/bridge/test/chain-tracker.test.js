import { describe, it, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PersistentStore } from '../lib/persistent-store.js'
import { LocalChainTracker, bitsToTarget, headerHash, UnknownHeightError } from '../lib/chain-tracker.js'
import { REAL_CHECKPOINT, REAL_HEADERS, EASY_CHECKPOINT, EASY_BITS, mine, mineChain } from './helpers/chain-fixtures.js'

let store, dir

async function open () {
  dir = await mkdtemp(join(tmpdir(), 'bridge-ct-'))
  store = new PersistentStore(dir)
  await store.open()
}

describe('LocalChainTracker', () => {
  beforeEach(open)
  afterEach(async () => {
    await store.close()
    await rm(dir, { recursive: true, force: true })
  })

  it('fixtures are real: the stated hash equals the rebuilt hash', () => {
    for (const h of REAL_HEADERS) assert.equal(headerHash(h), h.hash)
  })

  it('accepts real mainnet headers linked to the checkpoint', async () => {
    const t = new LocalChainTracker({ store, checkpoint: REAL_CHECKPOINT })
    assert.equal(await t.ingest(REAL_HEADERS), 2)
    assert.equal(await t.currentHeight(), 2)
    assert.equal(await t.isValidRootForHeight(REAL_HEADERS[1].merkleRoot, 2), true)
    assert.equal(await t.isValidRootForHeight('00'.repeat(32), 2), false)
  })

  it('refuses a mesh-style header with only height, hash and prevHash', async () => {
    const t = new LocalChainTracker({ store, checkpoint: REAL_CHECKPOINT })
    const { height, hash, prevHash } = REAL_HEADERS[0]
    assert.equal(await t.ingest([{ height, hash, prevHash }]), 0)
    assert.equal(t.tip, null)
  })

  it('rule 2: a header whose fields do not hash to the stated hash is refused', async () => {
    const t = new LocalChainTracker({ store, checkpoint: REAL_CHECKPOINT })
    assert.equal(await t.ingest([{ ...REAL_HEADERS[0], nonce: REAL_HEADERS[0].nonce + 1 }]), 0)
    assert.equal(await t.ingest([{ ...REAL_HEADERS[0], merkleRoot: '11'.repeat(32) }]), 0)
  })

  it('rule 3: a hash above the target is refused', async () => {
    const t = new LocalChainTracker({ store, checkpoint: EASY_CHECKPOINT })
    // Grind a header that is valid at easy bits, then claim a hard target for it.
    const good = mine(1001, EASY_CHECKPOINT.hash)
    const hard = { ...good, bits: 0x1d00ffff }
    hard.hash = headerHash(hard)
    assert.ok(BigInt('0x' + hard.hash) > bitsToTarget(0x1d00ffff))
    assert.equal(await t.ingest([hard]), 0)
  })

  it('rule 4: a broken link is refused, and a header above a gap is refused', async () => {
    const t = new LocalChainTracker({ store, checkpoint: EASY_CHECKPOINT })
    const chain = mineChain(EASY_CHECKPOINT, 3)
    const stray = mine(1001, 'dd'.repeat(32))
    assert.equal(await t.ingest([stray]), 0)
    assert.equal(await t.ingest([chain[0], chain[2]]), 1) // chain[2] has no validated parent
    assert.equal(t.tip.height, 1001)
  })

  it('rule 5: bits far easier than the validated chain are refused', async () => {
    const hardBits = 0x2000ffff // target 0xffff << 8*29, far harder than EASY_BITS
    const cp = { height: 1000, hash: 'ee'.repeat(32), bits: hardBits }
    const t = new LocalChainTracker({ store, checkpoint: cp })
    const first = mine(1001, cp.hash, { bits: hardBits })
    assert.equal(await t.ingest([first]), 1)
    const easy = mine(1002, first.hash, { bits: EASY_BITS })
    assert.equal(await t.ingest([easy]), 0)
    const four = mine(1002, first.hash, { bits: 0x2003fffc }) // 4x easier than its parent: refused by the step bound (2x)
    assert.equal(await t.ingest([four]), 0)
    const close = mine(1002, first.hash, { bits: 0x2001fffe }) // 2x easier: allowed
    assert.equal(await t.ingest([close]), 1)
  })

  it('stores to the vheaders sublevel and survives a restart', async () => {
    const t = new LocalChainTracker({ store, checkpoint: EASY_CHECKPOINT })
    const chain = mineChain(EASY_CHECKPOINT, 5)
    assert.equal(await t.ingest(chain), 5)
    const t2 = new LocalChainTracker({ store, checkpoint: EASY_CHECKPOINT })
    await t2.load()
    assert.equal(t2.tip.height, 1005)
    assert.equal(await t2.isValidRootForHeight(chain[2].merkleRoot, 1003), true)
  })

  it('an unknown height raises UNKNOWN_HEIGHT; heights at or below the checkpoint are unknown', async () => {
    const t = new LocalChainTracker({ store, checkpoint: EASY_CHECKPOINT })
    await t.ingest(mineChain(EASY_CHECKPOINT, 2))
    await assert.rejects(t.isValidRootForHeight('aa'.repeat(32), 5000), (e) => e instanceof UnknownHeightError && e.code === 'UNKNOWN_HEIGHT')
    await assert.rejects(t.isValidRootForHeight('aa'.repeat(32), 1000), { code: 'UNKNOWN_HEIGHT' })
  })

  it('reorgs to a strictly longer branch and not to an equal one', async () => {
    const t = new LocalChainTracker({ store, checkpoint: EASY_CHECKPOINT })
    const main = mineChain(EASY_CHECKPOINT, 4, { timestamp: 1 })
    await t.ingest(main)
    // Branch forks after main[1] (height 1002).
    const fork = []
    let prev = main[1].hash
    for (let h = 1003; h <= 1006; h++) { const x = mine(h, prev, { timestamp: 99999, root: 'cd'.repeat(32) }); fork.push(x); prev = x.hash }
    await t.ingest(fork.slice(0, 2)) // heights 1003, 1004: equal to tip, no switch
    assert.equal(t.tip.hash, main[3].hash)
    await t.ingest([fork[2]]) // 1005: longer
    assert.equal(t.tip.hash, fork[2].hash)
    assert.equal(t.tip.height, 1005)
    assert.equal((await t.headerAt(1003)).hash, fork[0].hash)
    assert.equal((await t.headerAt(1002)).hash, main[1].hash)
    assert.equal(await t.isValidRootForHeight(main[2].merkleRoot, 1003), false)
  })

  it('replays headers already in the old store, stopping at the first failure', async () => {
    const chain = mineChain(EASY_CHECKPOINT, 6)
    await store.putHeaders(chain.slice(0, 3))
    // A mesh-style header (three fields) at 1004, then a good one at 1005.
    await store.putHeaders([{ height: 1004, hash: chain[3].hash, prevHash: chain[3].prevHash }, chain[4]])
    const t = new LocalChainTracker({ store, checkpoint: EASY_CHECKPOINT })
    assert.equal(await t.replayFromStore(), 3)
    assert.equal(t.tip.height, 1003)
    assert.equal(await t.headerAt(1005), null)
  })
})
