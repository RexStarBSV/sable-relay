import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { createHash } from 'node:crypto'
import { MerklePath } from '@bsv/sdk'
import { pairHash } from '../lib/merkle-formats.js'
import { verifyTxInBlock, junglebusProofToProof, merklePathFromProof } from '../lib/merkle-verify.js'
import { TxConfirmer } from '../lib/tx-confirmer.js'
import { MeshConfirmResponder } from '../lib/tx-confirm-responder.js'

const leaf = (n) => createHash('sha256').update('tx' + n).digest('hex')
const BH = 'cd'.repeat(32)

// independent tree builder (Bitcoin rules: odd level duplicates the last node)
function tree (ids) {
  const levels = [ids.slice()]
  while (levels[levels.length - 1].length > 1) {
    const cur = levels[levels.length - 1]
    const next = []
    for (let i = 0; i < cur.length; i += 2) next.push(pairHash(cur[i], cur[i + 1] ?? cur[i]))
    levels.push(next)
  }
  return levels
}
function bump (levels, idx, height) {
  const path = []
  for (let h = 0; h < levels.length - 1; h++) {
    const pos = Math.floor(idx / 2 ** h)
    const sib = pos ^ 1
    const lv = levels[h]
    const l = []
    const sibLeaf = sib < lv.length ? { offset: sib, hash: lv[sib] } : { offset: sib, duplicate: true }
    if (h === 0) l.push(...(pos % 2 === 0 ? [{ offset: pos, hash: lv[pos] }, sibLeaf] : [sibLeaf, { offset: pos, hash: lv[pos] }]))
    else l.push(sibLeaf)
    path.push(l)
  }
  return { blockHeight: height, path }
}
const ids = [1, 2, 3, 4, 5].map(leaf)
const levels = tree(ids)
const ROOT = levels[levels.length - 1][0]
const H = 700
const tracker = (root = ROOT, validated = [H]) => ({
  async headerAt (h) { if (!validated.includes(h)) return null; return { height: h, hash: BH, merkleRoot: root } }
})

describe('verifyTxInBlock', () => {
  for (let i = 0; i < ids.length; i++) {
    it(`leaf ${i} (incl. duplicated odd node) verifies`, async () => {
      const proof = junglebusProofToProof(bump(levels, i, H), ids[i])
      assert.ok(proof)
      assert.equal(proof.index, i)
      const mp = merklePathFromProof(ids[i], H, proof)
      assert.equal(mp.computeRoot(ids[i]), ROOT) // round trip against independently built root
      assert.equal(await verifyTxInBlock(mp, ids[i], H, tracker()), true)
    })
  }
  it('wrong root -> false', async () => {
    const mp = merklePathFromProof(ids[0], H, junglebusProofToProof(bump(levels, 0, H), ids[0]))
    assert.equal(await verifyTxInBlock(mp, ids[0], H, tracker('11'.repeat(32))), false)
  })
  it('tampered sibling -> false', async () => {
    const proof = junglebusProofToProof(bump(levels, 2, H), ids[2])
    proof.nodes[1] = 'ee'.repeat(32)
    assert.equal(await verifyTxInBlock(merklePathFromProof(ids[2], H, proof), ids[2], H, tracker()), false)
  })
  it('proof for another txid -> false', async () => {
    const mp = merklePathFromProof(ids[0], H, junglebusProofToProof(bump(levels, 0, H), ids[0]))
    assert.equal(await verifyTxInBlock(mp, leaf(99), H, tracker()), false)
  })
  it('unvalidated height -> null', async () => {
    const mp = merklePathFromProof(ids[0], H, junglebusProofToProof(bump(levels, 0, H), ids[0]))
    assert.equal(await verifyTxInBlock(mp, ids[0], H, tracker(ROOT, [])), null)
    const throwing = { async headerAt () { throw new Error('unknown') } }
    assert.equal(await verifyTxInBlock(mp, ids[0], H, throwing), null)
  })
  it('malformed junglebus shapes map to null', () => {
    assert.equal(junglebusProofToProof(null, ids[0]), null)
    assert.equal(junglebusProofToProof({ path: [] }, ids[0]), null)
    assert.equal(junglebusProofToProof({ path: [[{ offset: 0, hash: 'zz' }]] }, ids[0]), null)
    assert.equal(junglebusProofToProof(bump(levels, 0, H), leaf(99)), null)
  })
  it('SDK MerklePath built from the BUMP agrees', () => {
    const j = bump(levels, 3, H)
    j.path[0] = j.path[0].map(l => l.hash === ids[3] ? { ...l, txid: true } : l)
    assert.equal(new MerklePath(H, j.path).computeRoot(ids[3]), ROOT)
  })
})

function mkPeers () {
  const pm = new EventEmitter()
  pm.peers = new Map()
  const addPeer = (pk, onSend, auth = true) => {
    const conn = { authenticated: auth, connected: true, sent: [], send (m) { this.sent.push(m); onSend && onSend(m, pk) } }
    pm.peers.set(pk, conn)
    return conn
  }
  return { pm, addPeer }
}
function mkStore (ids2, pre = {}) {
  const blocks = new Map(Object.entries(pre))
  const calls = []
  return {
    calls,
    async * listTxIds () { for (const i of ids2) yield i },
    async getTxBlock (t) { return blocks.get(t) || null },
    async confirmTx (t, h, ht, p) { calls.push([t, h, ht, p]); blocks.set(t, { blockHash: h, height: ht, verified: !!p, proof: p }) }
  }
}
const ok = (j) => ({ ok: true, json: async () => j })

describe('confirmer mesh-first then provider', () => {
  it('a verifying mesh response confirms verified with no provider', async () => {
    const { pm, addPeer } = mkPeers()
    const store = mkStore([ids[2]])
    const proof = junglebusProofToProof(bump(levels, 2, H), ids[2])
    const c = new TxConfirmer({ store, chainTracker: tracker(), peerManager: pm, meshTimeoutMs: 1000 })
    addPeer('aa', (m) => { if (m.type === 'tx_confirm_request') setImmediate(() => pm.emit('peer:message', { pubkeyHex: 'aa', message: { type: 'tx_confirm_response', txid: m.txid, height: H, blockHash: 'ff'.repeat(32), proof } })) })
    assert.equal(await c.cycle(), 1)
    assert.deepEqual(store.calls[0], [ids[2], BH, H, proof]) // blockHash from OUR header, not the peer
  })
  it('FORGED mesh response (root mismatch) is rejected, then provider fallback runs', async () => {
    const { pm, addPeer } = mkPeers()
    const store = mkStore([ids[2]])
    const forged = { nodes: ['ab'.repeat(32), 'cd'.repeat(32), 'ef'.repeat(32)], index: 2 }
    let providerCalls = 0
    const c = new TxConfirmer({ store, chainTracker: tracker(), peerManager: pm, meshTimeoutMs: 100, providerKind: 'junglebus', providerBase: 'https://jb', providerFetch: async () => { providerCalls++; return { ok: false, status: 404 } } })
    addPeer('aa', (m) => { if (m.type === 'tx_confirm_request') setImmediate(() => pm.emit('peer:message', { pubkeyHex: 'aa', message: { type: 'tx_confirm_response', txid: m.txid, height: H, blockHash: BH, proof: forged } })) })
    assert.equal(await c.cycle(), 0)
    assert.equal(store.calls.length, 0)
    assert.ok(providerCalls > 0)
  })
  it('unsolicited / unauthenticated / unasked responses are ignored', async () => {
    const { pm, addPeer } = mkPeers()
    const store = mkStore([ids[0]])
    const proof = junglebusProofToProof(bump(levels, 0, H), ids[0])
    const c = new TxConfirmer({ store, chainTracker: tracker(), peerManager: pm, meshTimeoutMs: 100 })
    addPeer('aa', () => {})
    addPeer('bb', () => {}, false)
    const msg = { type: 'tx_confirm_response', txid: ids[0], height: H, blockHash: BH, proof }
    pm.emit('peer:message', { pubkeyHex: 'aa', message: msg }) // nothing pending
    const p = c.cycle()
    await new Promise(r => setTimeout(r, 10))
    pm.emit('peer:message', { pubkeyHex: 'bb', message: msg }) // not asked / not authenticated
    pm.emit('peer:message', { pubkeyHex: 'zz', message: msg })
    assert.equal(await p, 0)
    assert.equal(store.calls.length, 0)
  })
  it('no mesh response -> provider proof verifies -> confirmed verified', async () => {
    const { pm, addPeer } = mkPeers()
    addPeer('aa', () => {})
    const store = mkStore([ids[4]])
    const urls = []
    const c = new TxConfirmer({
      store, chainTracker: tracker(), peerManager: pm, meshTimeoutMs: 30, providerKind: 'junglebus', providerBase: 'https://jb',
      providerFetch: async (u) => { urls.push(u); return u.includes('/proof/') ? ok(bump(levels, 4, H)) : ok({ block_hash: 'ab'.repeat(32), block_height: H }) }
    })
    assert.equal(await c.cycle(), 1)
    assert.ok(urls.some(u => u.endsWith(`/v1/transaction/proof/${ids[4]}`)))
    assert.equal(store.calls[0][1], BH)
    assert.equal(store.calls[0][3].index, 4)
  })
  it('provider proof with wrong root -> not confirmed', async () => {
    const store = mkStore([ids[1]])
    const c = new TxConfirmer({
      store, chainTracker: tracker('11'.repeat(32)), providerKind: 'junglebus', providerBase: 'https://jb',
      providerFetch: async (u) => u.includes('/proof/') ? ok(bump(levels, 1, H)) : ok({ block_hash: BH, block_height: H })
    })
    assert.equal(await c.cycle(), 0)
    assert.equal(store.calls.length, 0)
  })
  it('height not validated yet -> unverified placement (proof null)', async () => {
    const store = mkStore([ids[1]])
    const c = new TxConfirmer({
      store, chainTracker: tracker(ROOT, []), providerKind: 'junglebus', providerBase: 'https://jb',
      providerFetch: async (u) => u.includes('/proof/') ? ok(bump(levels, 1, H)) : ok({ block_hash: BH, block_height: H })
    })
    assert.equal(await c.cycle(), 1)
    assert.deepEqual(store.calls[0], [ids[1], BH, H, null])
  })
  it('proof endpoint down -> unverified placement', async () => {
    const store = mkStore([ids[1]])
    const c = new TxConfirmer({
      store, chainTracker: tracker(), providerKind: 'junglebus', providerBase: 'https://jb', retries: 1,
      providerFetch: async (u) => u.includes('/proof/') ? { ok: false, status: 500 } : ok({ block_hash: BH, block_height: H })
    })
    assert.equal(await c.cycle(), 1)
    assert.equal(store.calls[0][3], null)
  })
})

describe('MeshConfirmResponder', () => {
  const proof = { nodes: ['aa'.repeat(32)], index: 1 }
  const setup = (rec, o = {}) => {
    const { pm, addPeer } = mkPeers()
    const store = { async getTxBlock (t) { return t === ids[0] ? rec : null } }
    const r = new MeshConfirmResponder(pm, store, o)
    return { pm, conn: addPeer('aa', null), conn2: addPeer('bb', null, false), r }
  }
  const req = (pm, pk, txid) => { pm.emit('peer:message', { pubkeyHex: pk, message: { type: 'tx_confirm_request', txid } }); return new Promise(r => setTimeout(r, 15)) }
  it('serves a stored verified proof', async () => {
    const { pm, conn } = setup({ blockHash: BH, height: H, verified: true, proof })
    await req(pm, 'aa', ids[0])
    assert.deepEqual(conn.sent, [{ type: 'tx_confirm_response', txid: ids[0], height: H, blockHash: BH, proof }])
  })
  it('nothing for unknown txid, unverified record, or unauthenticated peer', async () => {
    const a = setup({ blockHash: BH, height: H, verified: true, proof })
    await req(a.pm, 'aa', ids[1])
    await req(a.pm, 'bb', ids[0])
    assert.equal(a.conn.sent.length + a.conn2.sent.length, 0)
    const b = setup({ blockHash: BH, height: H, verified: false })
    await req(b.pm, 'aa', ids[0])
    assert.equal(b.conn.sent.length, 0)
  })
  it('rate limits per peer', async () => {
    const { pm, conn } = setup({ blockHash: BH, height: H, verified: true, proof }, { maxPerWindow: 2 })
    for (let i = 0; i < 5; i++) await req(pm, 'aa', ids[0])
    assert.equal(conn.sent.length, 2)
  })
})
