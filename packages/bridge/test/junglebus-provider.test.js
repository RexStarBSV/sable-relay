import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { HeaderSource, parseJunglebusHeader } from '../lib/header-source.js'
import { TxConfirmer } from '../lib/tx-confirmer.js'

const ok = (j) => ({ ok: true, status: 200, json: async () => j })
const H = (n) => n.toString(16).padStart(64, '0')
const jb = (h) => ({ hash: H(h).toUpperCase(), height: h, time: 1000 + h, nonce: 7, version: 536870912, merkleroot: H(h + 5000).toUpperCase(), bits: '18227eb6' })

function mkHs (fetchFn, extra = {}) {
  const hs = new HeaderSource({
    peerManager: {}, headerRelay: {}, log: () => {},
    chainTracker: { tip: null, checkpoint: { height: 100, hash: H(100), bits: 0x18227eb6 } },
    providerBase: 'https://jb.test', providerKind: 'junglebus', providerFetch: fetchFn, ...extra
  })
  const staged = []
  hs._stage = (src, hdrs) => { staged.push(...hdrs); return hdrs.length }
  hs.flush = async () => 0
  return { hs, staged }
}

describe('parseJunglebusHeader', () => {
  it('maps fields, lowercases hashes, parses bits hex', () => {
    const h = parseJunglebusHeader(jb(5), 'ab'.repeat(32))
    assert.deepEqual(h, { height: 5, hash: H(5), prevHash: 'ab'.repeat(32), merkleRoot: H(5005), timestamp: 1005, bits: 0x18227eb6, nonce: 7, version: 536870912 })
  })
  it('numeric bits pass through; no prevHash or record gives null', () => {
    assert.equal(parseJunglebusHeader({ ...jb(5), bits: 99 }, 'a'.repeat(64)).bits, 99)
    assert.equal(parseJunglebusHeader(jb(5), undefined), null)
    assert.equal(parseJunglebusHeader(null, 'a'), null)
  })
})

describe('junglebus header polling', () => {
  it('chains prevHash from the tip hash then from each parsed header', async () => {
    const urls = []
    const { hs, staged } = mkHs(async (u) => {
      urls.push(u)
      if (u.endsWith('/v1/block_header/tip')) return ok(jb(104))
      return ok(jb(Number(u.split('/').pop())))
    })
    await hs.pollProvider()
    assert.deepEqual(staged.map(h => h.height), [101, 102, 103, 104])
    assert.equal(staged[0].prevHash, hs.tipHash)
    assert.equal(staged[0].prevHash, H(100))
    for (let i = 1; i < staged.length; i++) assert.equal(staged[i].prevHash, staged[i - 1].hash)
    assert.ok(urls[0].endsWith('/v1/block_header/tip'))
    assert.ok(urls[1].endsWith('/v1/block_header/get/101'))
    assert.equal(hs.status().provider.kind, 'junglebus')
  })
  it('a height mismatch stops the chain', async () => {
    const { hs, staged } = mkHs(async (u) => {
      if (u.endsWith('/tip')) return ok(jb(105))
      const h = Number(u.split('/').pop())
      return ok(h === 103 ? jb(999) : jb(h))
    })
    await hs.pollProvider()
    assert.deepEqual(staged.map(h => h.height), [101, 102])
    assert.equal(hs.badPow, 1)
  })
  it('a failed fetch stops the range without staging past the gap', async () => {
    const { hs, staged } = mkHs(async (u) => {
      if (u.endsWith('/tip')) return ok(jb(105))
      const h = Number(u.split('/').pop())
      if (h === 102) return { ok: false, status: 500, json: async () => ({}) }
      return ok(jb(h))
    })
    await hs.pollProvider()
    assert.deepEqual(staged.map(h => h.height), [101])
    assert.equal(hs.providerErrors, 1)
  })
})

describe('junglebus tx confirmer', () => {
  const tx = (n) => String(n).padStart(64, '0')
  const BH = 'cd'.repeat(32)
  function mk (provider) {
    const calls = []
    const store = {
      async * listTxIds () { yield tx(1) },
      async getTxBlock () { return null },
      async confirmTx (t, h, ht, p) { calls.push([t, h, ht, p]) }
    }
    const urls = []
    const c = new TxConfirmer({ store, providerKind: 'junglebus', providerBase: 'https://jb.test/', providerFetch: async (u) => { urls.push(u); return ok(provider) } })
    return { c, calls, urls }
  }
  it('confirms from block_hash/block_height', async () => {
    const { c, calls, urls } = mk({ id: tx(1), block_hash: BH.toUpperCase(), block_height: 900, merkle_proof: null })
    assert.equal(await c.cycle(), 1)
    assert.deepEqual(calls[0], [tx(1), BH, 900, null])
    assert.equal(urls[0], `https://jb.test/v1/transaction/get/${tx(1)}`)
  })
  it('leaves unmined, bad hash, or height<=0 alone', async () => {
    for (const j of [{ block_hash: null, block_height: 0 }, { block_hash: 'zz', block_height: 5 }, { block_hash: BH, block_height: 0 }, { block_hash: BH }]) {
      const { c, calls } = mk(j)
      assert.equal(await c.cycle(), 0)
      assert.equal(calls.length, 0)
    }
  })
})
