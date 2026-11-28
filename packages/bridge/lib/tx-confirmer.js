/**
 * TxConfirmer: marks stored txs confirmed by asking the provider (over the
 * injected providerFetch, which is Tor-only in all-Tor mode) where each tx sits.
 * With a chainTracker, a tx is confirmed VERIFIED (proof stored, verified:true) only when its merkle proof hashes
 * to the merkle root of a header this node validated itself; proofs come from authenticated mesh peers first
 * (tx_confirm_request / tx_confirm_response) and then from the provider. A proof that does not match is never
 * stored. When this node has not validated the height yet, the block placement is stored unverified
 * (proof=null). Never un-confirms anything.
 */
import { verifyTxInBlock, junglebusProofToProof, merklePathFromProof, isValidProofShape } from './merkle-verify.js'

const HEX64 = /^[0-9a-f]{64}$/

export class TxConfirmer {
  constructor (o = {}) {
    this.store = o.store
    this.providerFetch = o.providerFetch
    this.providerBase = o.providerBase ? String(o.providerBase).replace(/\/+$/, '') : null
    this.providerKind = o.providerKind === 'junglebus' ? 'junglebus' : 'woc'
    this.pollMs = o.pollMs || 120000
    this.perPoll = o.perPoll || 25
    this.retries = o.retries || 3
    this.maxBackoff = o.maxBackoff || 8 // skip up to this many cycles when the provider is persistently down
    this.initialDelayMs = o.initialDelayMs || 30000 // let Tor build circuits before the first cycle (avoids a cold-start backoff)
    this.chainTracker = o.chainTracker || null
    this.peerManager = o.peerManager || null
    this.meshTimeoutMs = o.meshTimeoutMs ?? 4000
    this.maxMeshPeers = o.maxMeshPeers || 8
    this._pending = new Map() // txid -> { asked:Set, result:null|{height,blockHash,proof} }
    this._waiter = null
    this.verifiedCount = 0
    this._circuitSeq = 0
    this._downStreak = 0
    this._skipCycles = 0
    this._log = o.log || (() => {})
    this._now = o.now || Date.now
    this._timer = null
    this._initial = null
    this._running = false
    this.confirmed = 0
    this.lastCycleAt = null
    if (this.peerManager && this.chainTracker) {
      this.peerManager.on('peer:message', ({ pubkeyHex, message }) => {
        if (message && message.type === 'tx_confirm_response') this._onMeshResponse(pubkeyHex, message).catch(() => {})
      })
    }
  }

  start () {
    if (this._timer) return
    if (!(this.providerBase && this.providerFetch) && !(this.peerManager && this.chainTracker)) return
    this._timer = setInterval(() => { this.cycle().catch(() => {}) }, this.pollMs)
    this._timer.unref?.()
    this._initial = setTimeout(() => { this.cycle().catch(() => {}) }, this.initialDelayMs)
    this._initial.unref?.()
  }

  stop () {
    if (this._timer) clearInterval(this._timer)
    if (this._initial) clearTimeout(this._initial)
    this._timer = null
    this._initial = null
  }

  // GET a provider path over providerFetch (Tor in all-Tor mode; no other path). The first attempt reuses
  // the cached circuit; on failure (e.g. a Cloudflare 403 on one Tor exit) each retry forces a fresh Tor
  // circuit (via the init.circuit tag the Tor fetch honours), which usually isn't blocked.
  async _getJson (path) {
    let lastErr = null
    for (let attempt = 0; attempt < this.retries; attempt++) {
      const init = { signal: AbortSignal.timeout(20000) }
      if (attempt > 0) init.circuit = `confirm-${++this._circuitSeq}`
      try {
        const res = await this.providerFetch(this.providerBase + path, init)
        if (!res || !res.ok) throw new Error(`HTTP ${res ? res.status : 'none'} for ${path}`)
        return await res.json()
      } catch (e) { lastErr = e }
    }
    throw lastErr
  }

  _meshPeers () {
    const out = []
    if (!this.peerManager || !this.chainTracker) return out
    for (const [pk, c] of this.peerManager.peers) {
      if (c && c.authenticated === true && c.connected !== false) out.push([pk, c])
      if (out.length >= this.maxMeshPeers) break
    }
    return out
  }

  // A mesh answer is only a claim. It is accepted only from a peer we asked, and only when the proof hashes to
  // the merkle root of a header this node validated (verifyTxInBlock === true).
  async _onMeshResponse (pubkeyHex, msg) {
    const txid = typeof msg.txid === 'string' ? msg.txid.toLowerCase() : ''
    const p = this._pending.get(txid)
    if (!p || p.result || !p.asked.has(pubkeyHex)) return
    const c = this.peerManager.peers.get(pubkeyHex)
    if (!c || c.authenticated !== true) return
    if (!Number.isInteger(msg.height) || msg.height <= 0 || !isValidProofShape(msg.proof)) return
    const mp = merklePathFromProof(txid, msg.height, msg.proof)
    if (!mp) return
    if (await verifyTxInBlock(mp, txid, msg.height, this.chainTracker) !== true) {
      this._log(`[confirm] mesh proof for ${txid} from ${pubkeyHex.slice(0, 8)} rejected (does not match our validated header)`)
      return
    }
    const header = await this.chainTracker.headerAt(msg.height)
    if (!header || !HEX64.test(header.hash || '') || p.result) return
    p.result = { height: msg.height, blockHash: header.hash.toLowerCase(), proof: { nodes: msg.proof.nodes.slice(), index: msg.proof.index } }
    if (this._waiter) this._waiter()
  }

  /** Ask authenticated peers for proofs of all txids at once; wait one bounded window. Returns Map txid -> result. */
  async _meshRound (txids) {
    const found = new Map()
    const peers = this._meshPeers()
    if (peers.length === 0 || txids.length === 0 || !(this.meshTimeoutMs > 0)) return found
    for (const txid of txids) this._pending.set(txid, { asked: new Set(peers.map(([pk]) => pk)), result: null })
    try {
      for (const txid of txids) for (const [, c] of peers) { try { c.send({ type: 'tx_confirm_request', txid }) } catch {} }
      await new Promise((resolve) => {
        const finish = () => { clearTimeout(t); this._waiter = null; resolve() }
        const t = setTimeout(finish, this.meshTimeoutMs)
        this._waiter = () => { if (txids.every(x => this._pending.get(x)?.result)) finish() }
      })
      for (const txid of txids) { const r = this._pending.get(txid)?.result; if (r) found.set(txid, r) }
    } finally {
      for (const txid of txids) this._pending.delete(txid)
    }
    return found
  }

  // Provider proof (junglebus only), verified against our own headers.
  // Returns { verdict: true|false|null, proof }.
  async _providerProof (txid, height) {
    if (!this.chainTracker || this.providerKind !== 'junglebus') return { verdict: null, proof: null }
    let j
    try { j = await this._getJson(`/v1/transaction/proof/${txid}`) } catch { return { verdict: null, proof: null } }
    const proof = junglebusProofToProof(j, txid)
    const mp = proof && merklePathFromProof(txid, height, proof)
    if (!mp) return { verdict: null, proof: null } // unusable proof: fall back to unverified placement
    return { verdict: await verifyTxInBlock(mp, txid, height, this.chainTracker), proof }
  }

  /** One bounded cycle. Returns the number of txs confirmed. Never throws. */
  async cycle () {
    if (this._running) return 0
    if (this._skipCycles > 0) { this._skipCycles--; return 0 } // backing off a down provider
    this._running = true
    let done = 0
    let attempts = 0
    let errors = 0
    try {
      const candidates = []
      for await (const txid of this.store.listTxIds()) {
        if (candidates.length >= this.perPoll) break
        if (typeof txid !== 'string' || !HEX64.test(txid)) continue
        if (await this.store.getTxBlock(txid) !== null) continue
        candidates.push(txid)
      }
      const meshFound = await this._meshRound(candidates)
      for (const txid of candidates) {
        const m = meshFound.get(txid)
        if (m) {
          await this.store.confirmTx(txid, m.blockHash, m.height, m.proof)
          done++
          this.verifiedCount++
          continue
        }
        if (!this.providerBase || !this.providerFetch) continue
        attempts++
        let j
        try {
          j = await this._getJson(this.providerKind === 'junglebus' ? `/v1/transaction/get/${txid}` : `/tx/hash/${txid}`)
        } catch (e) {
          errors++
          // Every lookup is failing (e.g. a provider that blocks Tor): give up this cycle early instead of
          // hammering it for all perPoll candidates. The finally block then backs off future cycles.
          if (done === 0 && errors >= 3) break
          continue
        }
        const jb = this.providerKind === 'junglebus'
        const rawHash = j && (jb ? j.block_hash : j.blockhash)
        const hash = typeof rawHash === 'string' ? rawHash.toLowerCase() : ''
        const height = j && (jb ? j.block_height : j.blockheight)
        if (!HEX64.test(hash) || !Number.isInteger(height) || height <= 0) continue
        if (!jb && !(j.confirmations > 0)) continue
        let proof = null
        let blockHash = hash
        const pp = await this._providerProof(txid, height)
        if (pp.verdict === false) {
          this._log(`[confirm] provider proof for ${txid} at ${height} does not match our validated header; not confirming`)
          continue
        }
        if (pp.verdict === true) {
          proof = pp.proof
          const hd = await this.chainTracker.headerAt(height)
          if (hd && HEX64.test(hd.hash || '')) blockHash = hd.hash.toLowerCase()
          this.verifiedCount++
        }
        await this.store.confirmTx(txid, blockHash, height, proof)
        done++
      }
    } catch (e) {
      this._log(`[confirm] cycle failed: ${e.message}`)
    } finally {
      this._running = false
      this.lastCycleAt = this._now()
      this.confirmed += done
      if (done > 0) this._log(`[confirm] confirmed ${done} tx block placement(s) this cycle (total ${this.confirmed})`)
      if (attempts > 0 && errors === attempts) {
        // Provider unreachable this whole cycle: back off exponentially (skip cycles) so a Tor-blocked
        // provider is not pounded every poll. Any later success resets it.
        this._downStreak = Math.min(this._downStreak + 1, this.maxBackoff)
        this._skipCycles = this._downStreak
        this._log(`[confirm] provider unreachable (${errors}/${attempts} failed); backing off ${this._skipCycles} cycle(s)`)
      } else {
        this._downStreak = 0
      }
    }
    return done
  }
}
