import { EventEmitter } from 'node:events'
import { verifyHeaderPow, bitsToTarget } from './chain-tracker.js'

/**
 * HeaderSource: where block headers come from when BSV P2P is off (all-Tor mode).
 *
 * Two kinds of voice, both reached over Tor by the bridge's normal routes:
 *   - mesh peers: header_announce / headers messages on the WebSocket mesh (lib/header-relay.js, gated to here)
 *   - one HTTP provider (WhatsOnChain by default) through providerFetch
 *
 * A voice is a mesh peer that finished the crypto handshake with a registered (or seed) key (conn.authenticated),
 * or the provider. Messages from a connection that has not completed the handshake are dropped.
 * Nothing a voice says is believed. A header is staged only if its own 80 bytes hash to its stated hash and that
 * hash is not above the target its bits encode (verifyHeaderPow). A staged header is handed to the LocalChainTracker
 * only when enough voices sent the same hash at that height (the provider plus at least `minAgreeWithProvider`
 * authenticated mesh voices, or at least `minAgree` authenticated mesh voices) AND its parent is the validated
 * header below it, a header on a kept side branch, the checkpoint, or another header in the same batch.
 * The tracker picks between branches by total work and only a strictly heavier branch moves the tip. When agreed
 * headers sit above the tip and none links, the source asks again from further below the tip (10, 20, ... 144 back)
 * so a one-block reorg is followed instead of stalling. The tracker then checks
 * everything again (hash, proof of work, link, plausible difficulty) and keeps the chain.
 * A peer's or the provider's claimed height is only a hint for what to ask next; it never becomes our height.
 *
 * What this cannot do: tell a real but shorter or older branch from the best one without seeing it, so a set of
 * voices that all lie by omission (or one operator running several mesh peers plus a lying provider) can hold the tip
 * back or show a real, older branch. It cannot make up a header that was never mined. When no header advances,
 * status() says so (stale, with ages) and the log says so once per change.
 */
export class HeaderSource extends EventEmitter {
  /**
   * @param {object} o
   * @param {import('./peer-manager.js').PeerManager} o.peerManager
   * @param {import('./header-relay.js').HeaderRelay} o.headerRelay
   * @param {import('./chain-tracker.js').LocalChainTracker} o.chainTracker
   * @param {object} [o.store] PersistentStore (putHeaders) for the old header table
   * @param {(url: string, init?: object) => Promise<Response>} [o.providerFetch] over Tor in all-Tor mode
   * @param {string[]} [o.providerBases] extra/alternate provider bases, tried in order after providerBase
   * @param {'woc'|'junglebus'} [o.providerKind='woc'] provider API shape (junglebus is reachable over Tor; WoC blocks Tor exits)
   * @param {number} [o.providerRetries=3] attempts per provider, each on a fresh Tor circuit (init.circuit tag)
   * @param {string|null} [o.providerBase] e.g. https://api.whatsonchain.com/v1/bsv/main ; null = no provider voice
   * @param {number} [o.minAgree=3] authenticated mesh voices needed when the provider is not one of the voices
   * @param {number} [o.minAgreeWithProvider=1] authenticated mesh voices needed together with the provider
   * @param {number} [o.pollMs=60000]
   * @param {number} [o.staleAfterMs=2*3600e3] tip block older than this, or no tip, is stale
   * @param {number} [o.providerPerPoll=20]
   * @param {() => number} [o.now]
   * @param {(m: string) => void} [o.log]
   */
  constructor (o) {
    super()
    this.peerManager = o.peerManager
    this.headerRelay = o.headerRelay
    this.tracker = o.chainTracker
    this.store = o.store || null
    this.providerFetch = o.providerFetch || null
    const norm = (b) => String(b).replace(/\/+$/, '')
    const bases = (Array.isArray(o.providerBases) ? o.providerBases : []).filter(Boolean).map(norm)
    if (o.providerBase) { const pb = norm(o.providerBase); if (!bases.includes(pb)) bases.unshift(pb) }
    this.providerBases = [...new Set(bases)]
    this.providerBase = this.providerBases.length ? this.providerBases[0] : null
    this.providerKind = o.providerKind === 'junglebus' ? 'junglebus' : 'woc'
    this.providerRetries = o.providerRetries || 3
    this.activeProviderIndex = 0
    this._circuitSeq = 0
    this._circuitTag = null
    this._debug = o.debug || null
    this._circuitSession = Math.random().toString(36).slice(2, 8)
    this.minAgree = o.minAgree || 3
    this.minAgreeWithProvider = Math.min(o.minAgreeWithProvider || 1, this.minAgree)
    this.reorgWindow = 144
    this.perSourceCap = o.perSourceCap || 1000
    this.rewind = 0 // how far below the tip the next requests start (0 = tip + 1)
    this._bySource = new Map()
    this.pollMs = o.pollMs || 60000
    this.staleAfterMs = o.staleAfterMs || 2 * 3600e3
    this.providerPerPoll = o.providerPerPoll || 20
    this._now = o.now || Date.now
    this._log = o.log || ((m) => console.log(m))
    this.maxStage = 6000
    this.stageTtlMs = 15 * 60e3
    this.stage = new Map() // `${height}:${hash}` -> { header, sources:Set, at }
    this.peerTips = new Map() // pubkey -> claimed height (hint only)
    this._lastReq = new Map()
    this._chain = Promise.resolve()
    this.lastAdvanceAt = null
    this.badPow = 0
    this.badPowBySource = new Map()
    this.refusedByTracker = 0
    this.providerErrors = 0
    this.providerLastError = null
    this.providerLastOkAt = null
    this._stale = null
    this._timers = []
    this._stopped = false
  }

  get sourceName () {
    const mesh = true
    const prov = !!(this.providerBase && this.providerFetch)
    return mesh && prov ? 'mesh+provider' : mesh ? 'mesh' : 'none'
  }

  get tipHeight () { return this.tracker.tip ? this.tracker.tip.height : this.tracker.checkpoint.height }
  get tipHash () { return this.tracker.tip ? this.tracker.tip.hash : this.tracker.checkpoint.hash }

  async start () {
    await this.tracker.load().catch((e) => this._log(`[headers] chain tracker load failed: ${e.message}`))
    const tip = this.tracker.tip
    if (tip) this.headerRelay.addHeader(tip)
    this._timers.push(setInterval(() => this._tick().catch(() => {}), this.pollMs))
    this._timers.push(setInterval(() => this._checkStale(), 60e3))
    for (const t of this._timers) t.unref?.()
    // First look right away (never blocks start-up).
    setTimeout(() => { this._tick().catch(() => {}); this._checkStale() }, 2000).unref?.()
  }

  stop () {
    this._stopped = true
    for (const t of this._timers) clearInterval(t)
    this._timers = []
  }

  // ── mesh voice ───────────────────────────────────────────

  /** Only a connection that finished the crypto handshake counts as a voice. */
  _authenticated (pubkeyHex) {
    const c = this.peerManager.peers.get(pubkeyHex)
    return !!c && c.authenticated === true
  }

  /** Number of authenticated, connected mesh peers plus one if the provider answered (for status and the chain routes). */
  voiceCount () {
    let n = 0
    for (const c of this.peerManager.peers.values()) if (c && c.authenticated === true && c.connected !== false) n++
    if (this.providerBase && this.providerLastOkAt !== null && this.providerLastError === null) n++
    return n
  }

  onMeshAnnounce (pubkeyHex, msg) {
    if (!this._authenticated(pubkeyHex)) return
    if (!msg || !Number.isInteger(msg.height) || msg.height < 0) return
    if (this.peerTips.size > 500 && !this.peerTips.has(pubkeyHex)) return
    this.peerTips.set(pubkeyHex, msg.height)
    if (msg.height > this.tipHeight) this._request(pubkeyHex)
    else if (msg.height < this.tipHeight) this.headerRelay._announceToPeer(pubkeyHex)
  }

  onMeshHeaders (pubkeyHex, msg) {
    if (!Array.isArray(msg.headers) || !this._authenticated(pubkeyHex)) return
    this._stage(pubkeyHex, msg.headers)
    this.flush().then(() => {
      const claimed = this.peerTips.get(pubkeyHex)
      if (claimed !== undefined && claimed > this.tipHeight) this._request(pubkeyHex)
    }).catch(() => {})
  }

  _fromHeight () { return Math.max(this.tracker.checkpoint.height + 1, this.tipHeight + 1 - this.rewind) }

  _request (pubkeyHex, force = false) {
    const last = this._lastReq.get(pubkeyHex) || 0
    if (!force && this._now() - last < 5000) return
    const conn = this.peerManager.peers.get(pubkeyHex)
    if (!conn || conn.connected === false) return
    this._lastReq.set(pubkeyHex, this._now())
    try { conn.send({ type: 'header_request', fromHeight: this._fromHeight() }) } catch {}
  }

  // ── provider voice ───────────────────────────────────────

  /** A new Tor circuit tag: varies per call, provider and attempt. */
  _freshCircuit (idx, attempt) {
    return `hdr-${this._circuitSession}-${++this._circuitSeq}-p${idx}-a${attempt}`
  }

  /**
   * GET a provider path. Providers are tried in order from the last good one; each gets up to providerRetries
   * attempts, every retry on a fresh Tor circuit (a Cloudflare 403 on one exit is usually absent on the next).
   * The circuit that last worked is reused (sticky), so a healthy provider costs one request and no new circuits.
   * Every request goes through providerFetch (Tor in all-Tor mode); there is no other path.
   */
  async _getJson (path) {
    let lastErr = null
    const n = this.providerBases.length
    for (let k = 0; k < n; k++) {
      const idx = (this.activeProviderIndex + k) % n
      const base = this.providerBases[idx]
      for (let attempt = 0; attempt < this.providerRetries; attempt++) {
        if (this._stopped && lastErr) throw lastErr
        if (attempt > 0 || k > 0) this._circuitTag = this._freshCircuit(idx, attempt)
        const init = { signal: AbortSignal.timeout(20000) }
        if (this._circuitTag) init.circuit = this._circuitTag
        try {
          const res = await this.providerFetch(base + path, init)
          if (!res || !res.ok) throw new Error(`HTTP ${res ? res.status : 'none'} for ${path}`)
          const j = await res.json()
          this.activeProviderIndex = idx
          return j
        } catch (e) {
          lastErr = e
          this._debug?.(`[headers] provider attempt ${attempt + 1}/${this.providerRetries} on base ${idx}: ${e.message}`)
        }
      }
    }
    throw lastErr || new Error('no provider configured')
  }

  /** One provider look: ask the provider's height, fetch up to providerPerPoll headers above our tip, stage them. */
  async pollProvider () {
    if (!this.providerBase || !this.providerFetch) return 0
    try {
      const jb = this.providerKind === 'junglebus'
      const info = await this._getJson(jb ? '/v1/block_header/tip' : '/chain/info')
      const hint = info && (jb ? info.height : info.blocks)
      const claimed = Number.isInteger(hint) ? hint : null // a hint for how many to ask for, never our height
      if (claimed === null) throw new Error(jb ? 'provider block_header/tip has no height' : 'provider chain/info has no block count')
      let staged = 0
      const from = this._fromHeight()
      const to = Math.min(claimed, from + this.providerPerPoll - 1)
      // JungleBus by-height records carry no previous hash: chain it from the hash at from-1 (our tip, or the
      // checkpoint) and then from each header just parsed. A wrong link makes the rebuilt 80 bytes hash differently
      // from the stated hash, so verifyHeaderPow rejects it; a gap or mismatch stops the range.
      let prevHash = jb ? this.tipHash : null
      for (let h = from; h <= to && !this._stopped; h++) {
        const j = await this._getJson(jb ? `/v1/block_header/get/${h}` : `/block/height/${h}`)
        const hdr = jb ? parseJunglebusHeader(j, prevHash) : parseProviderHeader(j)
        if (!hdr || hdr.height !== h) { this.badPow++; this._bump('provider'); if (jb) break; continue }
        staged += this._stage('provider', [hdr])
        if (jb) prevHash = hdr.hash
      }
      this.providerLastOkAt = this._now()
      this.providerLastError = null
      if (staged) await this.flush()
      return staged
    } catch (e) {
      this.providerErrors++
      this.providerLastError = e.message
      this._log(`[headers] provider poll failed: ${e.message}`)
      return 0
    }
  }

  async _tick () {
    if (this._stopped) return
    // Ask every mesh peer that claims to be ahead; the provider as the second voice.
    for (const [pk, claimed] of this.peerTips) if (claimed > this.tipHeight) this._request(pk)
    // Expire staged headers nobody confirmed.
    const cut = this._now() - this.stageTtlMs
    for (const [k, e] of this.stage) if (e.at < cut) this.stage.delete(k)
    await this.pollProvider()
  }

  // ── staging and acceptance ───────────────────────────────

  _bump (source) { this.badPowBySource.set(source, (this.badPowBySource.get(source) || 0) + 1) }

  /** The easiest target a staged header may claim: 16 times the tip's (or the checkpoint's) target; null = no reference. */
  _stageTargetLimit () {
    const ref = this.tracker.tip ? this.tracker.tip.bits : this.tracker.checkpoint.bits
    const t = ref ? bitsToTarget(ref) : null
    return t === null ? null : t * 16n
  }

  _dropFromSource (source, key) {
    const e = this.stage.get(key)
    if (e) { e.sources.delete(source); if (e.sources.size === 0) this.stage.delete(key) }
    const set = this._bySource.get(source)
    if (set) set.delete(key)
  }

  /** @returns {number} headers staged (passed the standalone proof-of-work check and the height and difficulty window) */
  _stage (source, headers) {
    let n = 0
    const cp = this.tracker.checkpoint.height
    const low = Math.max(cp, this.tipHeight - this.reorgWindow) // the reorg window below the tip
    const limit = this._stageTargetLimit()
    for (const h of headers.slice(0, 1000)) {
      if (!verifyHeaderPow(h)) {
        this.badPow++
        this._bump(source)
        if ((this.badPowBySource.get(source) || 0) % 10 === 1) this._log(`[headers] REJECTED header without valid proof of work from ${shortSource(source)} (total from it: ${this.badPowBySource.get(source)})`)
        continue
      }
      if (h.height <= low || h.height > this.tipHeight + 2000) continue
      if (limit !== null && bitsToTarget(h.bits) > limit) { this.badPow++; this._bump(source); continue }
      const key = `${h.height}:${h.hash}`
      let e = this.stage.get(key)
      if (!e) {
        if (this.stage.size >= this.maxStage) {
          const oldest = this.stage.keys().next().value
          const oe = this.stage.get(oldest)
          for (const src of [...oe.sources]) this._dropFromSource(src, oldest)
        }
        e = { header: h, sources: new Set(), at: this._now() }
        this.stage.set(key, e)
      }
      if (!e.sources.has(source)) {
        let set = this._bySource.get(source)
        if (!set) { set = new Set(); this._bySource.set(source, set) }
        if (set.size >= this.perSourceCap) this._dropFromSource(source, set.values().next().value) // this source's own oldest
        e.sources.add(source)
        set.add(key)
      }
      n++
    }
    return n
  }

  /** Enough agreement for an entry? */
  _agreed (e) {
    let mesh = 0
    let prov = false
    for (const src of e.sources) { if (src === 'provider') prov = true; else mesh++ }
    return mesh >= this.minAgree || (prov && mesh >= this.minAgreeWithProvider)
  }

  /** Serialised: hand agreed, linked headers to the chain tracker. */
  flush () {
    const run = this._chain.then(() => this._flush())
    this._chain = run.catch(() => {})
    return run
  }

  async _parentOk (h) { return this.tracker.parentKnown(h) }

  async _flush () {
    let total = 0
    for (let round = 0; round < 6; round++) {
      const n = await this._flushOnce()
      if (n === null) break
      total += n
    }
    return total
  }

  /** @returns {number|null} accepted count, or null when nothing was handed over (stop looping) */
  async _flushOnce () {
    const agreed = []
    for (const e of this.stage.values()) if (this._agreed(e)) agreed.push(e.header)
    if (!agreed.length) return null
    agreed.sort((a, b) => a.height - b.height)
    const batch = []
    const inBatch = new Set()
    let unlinkedAbove = 0
    for (const h of agreed) {
      if (inBatch.has(h.prevHash) || await this._parentOk(h)) { batch.push(h); inBatch.add(h.hash) } else if (h.height > this.tipHeight) unlinkedAbove++
    }
    if (!batch.length) {
      if (unlinkedAbove > 0) this._widen()
      return null
    }
    const before = this.tipHeight
    const beforeHash = this.tipHash
    const rejectedBefore = this.tracker.rejected
    const sideBefore = this.tracker._side.size
    await this.tracker.ingest(batch)
    this.refusedByTracker += this.tracker.rejected - rejectedBefore
    const accepted = []
    for (const h of batch) {
      this.stage.delete(`${h.height}:${h.hash}`)
      for (const set of this._bySource.values()) set.delete(`${h.height}:${h.hash}`)
      const v = await this.tracker.headerAt(h.height)
      if (v && v.hash === h.hash) accepted.push(h)
    }
    if (this.tracker.rejected > rejectedBefore) this._log(`[headers] chain tracker refused ${this.tracker.rejected - rejectedBefore} agreed header(s) (bad link or implausible difficulty)`)
    if (unlinkedAbove > 0 && this.tipHash === beforeHash) this._widen()
    if (this.tipHash === beforeHash) return this.tracker._side.size > sideBefore ? 0 : null
    this.lastAdvanceAt = this._now()
    this._lastReq.clear()
    if (unlinkedAbove === 0) this.rewind = 0
    // The relay carries the validated branch (it follows total work itself).
    this.headerRelay.addHeaders(accepted)
    if (this.store) { try { await this.store.putHeaders(accepted) } catch {} }
    const tip = this.tracker.tip
    this._log(`[headers] ${this.sourceName}: validated tip ${tip.height} (${tip.height >= before ? '+' + (tip.height - before) : 'reorg to a heavier branch'})`)
    this.emit('block', { height: tip.height, hash: tip.hash, time: this.lastAdvanceAt })
    this._checkStale()
    try { this.headerRelay.announceToAll() } catch {}
    return accepted.length
  }

  /** Agreed headers sit above the tip and none links: ask again from further below the tip (10, 20, 40 ... 144). */
  _widen () {
    const next = this.rewind === 0 ? 10 : Math.min(this.rewind * 2, this.reorgWindow)
    if (next === this.rewind) return
    this.rewind = next
    this._log(`[headers] agreed headers above the tip do not link to it: asking again from ${this.rewind} block(s) below the tip (possible reorg)`)
    for (const pk of this.peerManager.peers.keys()) if (this._authenticated(pk)) this._request(pk, true)
    this.pollProvider().catch(() => {})
  }

  // ── status ───────────────────────────────────────────────

  status () {
    const now = this._now()
    const tip = this.tracker.tip
    const tipTimeAge = tip && Number.isFinite(tip.timestamp) ? Math.max(0, Math.floor(now / 1000) - tip.timestamp) : null
    const stale = !tip || (tipTimeAge !== null && tipTimeAge * 1000 > this.staleAfterMs)
    let pending = 0
    for (const e of this.stage.values()) if (!this._agreed(e)) pending++
    return {
      source: this.sourceName,
      minAgree: this.minAgree,
      minAgreeWithProvider: this.minAgreeWithProvider,
      rewind: this.rewind,
      height: tip ? tip.height : null,
      hash: tip ? tip.hash : null,
      ageSeconds: this.lastAdvanceAt === null ? null : Math.floor((now - this.lastAdvanceAt) / 1000),
      tipTimeAgeSeconds: tipTimeAge,
      stale,
      pending,
      rejected: { badProofOfWork: this.badPow, refusedByTracker: this.refusedByTracker },
      provider: this.providerBase ? { kind: this.providerKind, ok: this.providerLastError === null && this.providerLastOkAt !== null, errors: this.providerErrors, configured: this.providerBases.length, active: this.activeProviderIndex } : null
    }
  }

  _checkStale () {
    const s = this.status()
    if (this._stale === s.stale) return
    this._stale = s.stale
    if (s.stale) {
      this._log(`[headers] STALE: no validated tip${s.tipTimeAgeSeconds !== null ? ` newer than ${Math.floor(s.tipTimeAgeSeconds / 60)} min` : ''}; ` +
        `source ${s.source}, needs the provider plus ${s.minAgreeWithProvider} authenticated mesh voice(s), or ${s.minAgree} authenticated mesh voices; ${s.pending} header(s) waiting for agreement. Height-dependent checks use the last validated tip only.`)
    } else {
      this._log(`[headers] fresh again: validated tip ${s.height}`)
    }
  }
}

function shortSource (s) { return s === 'provider' ? 'the provider' : `mesh peer ${String(s).slice(0, 12)}` }

/** Header status for the BSV P2P path (for status parity). */
export function p2pHeaderStatus (bsvNode, now = Date.now) {
  const at = bsvNode ? bsvNode.lastHeightAt : null
  const ageSeconds = at ? Math.floor((now() - at) / 1000) : null
  return {
    source: 'p2p',
    height: bsvNode ? bsvNode.bestHeight : null,
    ageSeconds,
    stale: !bsvNode || ageSeconds === null ? !bsvNode || bsvNode.connectedCount === 0 : ageSeconds > 2 * 3600
  }
}

/** Turn a WhatsOnChain-shaped block record into the six-field header (hashes in display order). */
export function parseProviderHeader (j) {
  if (!j || typeof j !== 'object') return null
  const bits = typeof j.bits === 'string' ? parseInt(j.bits, 16) : j.bits
  const hdr = {
    height: j.height,
    hash: typeof j.hash === 'string' ? j.hash.toLowerCase() : j.hash,
    prevHash: typeof j.previousblockhash === 'string' ? j.previousblockhash.toLowerCase() : j.previousblockhash,
    merkleRoot: typeof j.merkleroot === 'string' ? j.merkleroot.toLowerCase() : j.merkleroot,
    timestamp: j.time,
    bits,
    nonce: j.nonce,
    version: j.version
  }
  return hdr
}

/** Turn a JungleBus block header record into the six-field header. It has no previous hash: the caller supplies the chained one. */
export function parseJunglebusHeader (j, prevHash) {
  if (!j || typeof j !== 'object' || typeof prevHash !== 'string') return null
  return {
    height: j.height,
    hash: String(j.hash).toLowerCase(),
    prevHash,
    merkleRoot: String(j.merkleroot).toLowerCase(),
    timestamp: j.time,
    bits: typeof j.bits === 'string' ? parseInt(j.bits, 16) : j.bits,
    nonce: j.nonce,
    version: j.version
  }
}
