/**
 * Mesh summary cache. A background refresher fetches each known bridge's /status (and, once, one crawler summary)
 * through an injected fetch route (the status server hands it the dial policy: Tor under tor.dial "all", the same
 * public-host checks and timeouts as /mesh/proxy), keeps the latest answer per bridge in memory with fetchedAt and the
 * error, and persists it so a restart serves last-known entries at once (marked stale) until fresh ones arrive.
 * The dashboard reads it with one same-origin request (GET /mesh/summary) instead of one proxied call per bridge.
 */
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs'
import { dirname } from 'node:path'

export const SUMMARY_FILE_VERSION = 1
const DEFAULTS = {
  intervalMs: 30_000, // refresh cadence
  staleMs: 120_000, // an entry older than this is served with stale = true
  concurrency: 3, // peers fetched at once
  timeoutMs: 15_000, // one peer call
  saveMinMs: 30_000, // at most one write to disk per this
  maxEntryBytes: 96 * 1024, // one cached /status larger than this is reduced (peers.list dropped) or refused
  maxResponseBytes: 1024 * 1024, // the /mesh/summary document
  maxCrawlerPeers: 300,
  pruneMs: 10 * 60 * 1000, // an entry for a bridge that is no longer in the directory is dropped after this
  maxEntries: 200, // bridges tracked (the directory is fed by unsigned peer lists: never let it grow the cache without bound)
  statusMaxBytes: 256 * 1024, // streaming read cap for one /status answer
  crawlerHealthMaxBytes: 32 * 1024,
  crawlerPeersMaxBytes: 512 * 1024,
  snapshotCacheMs: 5000, // the snapshot (before self is attached) is reused for this long
  minIntervalMs: 10_000,
  maxConcurrency: 8
}

const clamp = (v, lo, hi, d) => (Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : d)
const str = (v, n) => (typeof v === 'string' ? v.slice(0, n) : null)
const num = (v) => (Number.isFinite(v) ? v : null)
export const CRAWLER_BUCKETS = ['success', 'no_version', 'refused', 'no_verack', 'not_bsv', 'dropped', 'error']
/** Crawler health: only the fields the dashboard reads, typed and capped. */
export function cleanCrawlerHealth (h) {
  if (!h || typeof h !== 'object') return { available: false }
  const buckets = {}
  if (h.buckets && typeof h.buckets === 'object') {
    // Only the crawler's own bucket names: an arbitrary key from a peer is never kept.
    for (const k of CRAWLER_BUCKETS) if (Number.isFinite(h.buckets[k])) buckets[k] = h.buckets[k]
  }
  return { available: h.available === true, verified: num(h.verified) ?? 0, totalKnown: num(h.totalKnown) ?? 0, buckets }
}
/** One crawler peer: typed, length-capped. */
export function cleanCrawlerPeer (p) {
  if (!p || typeof p !== 'object') return null
  const host = str(p.host, 255)
  if (!host) return null
  return { host, port: Number.isInteger(p.port) ? p.port : null, userAgent: str(p.userAgent, 100), height: num(p.height) }
}

const byteLen = (v) => Buffer.byteLength(JSON.stringify(v))

export class MeshSummary {
  /**
   * @param {object} o
   * @param {() => Array<{url:string,name?:string,pubkeyHex?:string}>} o.getBridges other known bridges (status base URLs)
   * @param {(url:string, init:object) => Promise<Response>} o.fetchPeer guarded fetch to a peer (dial policy)
   * @param {() => Promise<{health:object,peers:object[]}|null>} [o.localCrawler] the own bridge's crawler, if it has one
   * @param {string|null} [o.filePath] where to persist (temp file + rename); null = memory only
   * @param {() => number} [o.now]
   */
  constructor (o) {
    this._getBridges = o.getBridges
    this._fetchPeer = o.fetchPeer
    this._localCrawler = o.localCrawler || null
    this._filePath = o.filePath || null
    this._now = o.now || Date.now
    this._isLongUnreachable = typeof o.isLongUnreachable === 'function' ? o.isLongUnreachable : null // (pubkeyHex) => boolean; full view only
    this._onProbe = typeof o.onProbe === 'function' ? o.onProbe : null // (bridge, ok) after each status probe
    this._o = { ...DEFAULTS, ...Object.fromEntries(Object.entries(o.options || {}).filter(([, v]) => v !== undefined)) }
    this._o.intervalMs = clamp(this._o.intervalMs, this._o.minIntervalMs, 3600_000, DEFAULTS.intervalMs)
    this._o.concurrency = Math.floor(clamp(this._o.concurrency, 1, this._o.maxConcurrency, DEFAULTS.concurrency))
    this._o.timeoutMs = clamp(this._o.timeoutMs, 2000, 30_000, DEFAULTS.timeoutMs)
    this._isActive = o.isActive || (() => true)
    this._cache = null
    this._closed = false
    this._entries = new Map() // url -> { url, name, pubkeyHex, status, fetchedAt, error, errorAt }
    this._inflight = new Set()
    this._crawler = null // { source, fetchedAt, health, peers }
    this._crawlerInflight = false
    this._timer = null
    this._running = null
    this._lastSave = 0
    this._dirty = false
    this._crawlerCursor = 0
    this.stats = { rounds: 0, fetches: 0, maxInflight: 0 }
    this.load()
  }

  // ── persistence ──────────────────────────────────────

  load () {
    if (!this._filePath) return
    try {
      const doc = JSON.parse(readFileSync(this._filePath, 'utf8'))
      if (!doc || doc.version !== SUMMARY_FILE_VERSION || !Array.isArray(doc.entries)) return
      for (const e of doc.entries.slice(0, this._o.maxEntries)) {
        if (!e || typeof e.url !== 'string' || !Number.isFinite(e.fetchedAt || 0)) continue
        this._entries.set(e.url, { url: e.url, name: e.name || null, pubkeyHex: e.pubkeyHex || null, status: e.status || null, fetchedAt: e.fetchedAt || 0, error: e.error || null, errorAt: e.errorAt || null })
      }
      if (doc.crawler && doc.crawler.fetchedAt) {
        // A file written by an older build may hold raw crawler data: clean it exactly as a fresh answer is cleaned.
        const src = typeof doc.crawler.source === 'string' ? doc.crawler.source.slice(0, 300) : null
        this._crawler = { source: src, fetchedAt: doc.crawler.fetchedAt, health: cleanCrawlerHealth(doc.crawler.health), peers: (Array.isArray(doc.crawler.peers) ? doc.crawler.peers : []).slice(0, this._o.maxCrawlerPeers).map(cleanCrawlerPeer).filter(Boolean) }
      }
    } catch { /* no file or a damaged one: start empty */ }
  }

  /** Write the file (temp + rename). Skipped when nothing changed or the last write was under saveMinMs ago, unless forced. */
  save (force = false) {
    if (!this._filePath || (!this._dirty && !force)) return false
    const t = this._now()
    if (!force && t - this._lastSave < this._o.saveMinMs) return false
    const doc = { version: SUMMARY_FILE_VERSION, savedAt: t, entries: [...this._entries.values()], crawler: this._crawler }
    const tmp = this._filePath + '.tmp'
    try {
      mkdirSync(dirname(this._filePath), { recursive: true })
      writeFileSync(tmp, JSON.stringify(doc), { mode: 0o600 })
      renameSync(tmp, this._filePath)
      this._lastSave = t
      this._dirty = false
      return true
    } catch (e) {
      console.error('[mesh-summary] could not write', this._filePath, e.message)
      return false
    }
  }

  // ── refresher ────────────────────────────────────────

  start () {
    if (this._timer) return
    this._closed = false
    const tick = () => { this.refresh().catch(() => {}) }
    this._timer = setInterval(tick, this._o.intervalMs)
    if (this._timer.unref) this._timer.unref()
    setImmediate(tick)
  }

  async stop () {
    if (this._timer) { clearInterval(this._timer); this._timer = null }
    this._stopped = true
    this._closed = true // a tick queued before stop() must not start a round afterwards
    if (this._running) { try { await this._running } catch {} }
    this.save(true)
  }

  /** One round over the known bridges. A round already running is joined, not doubled. */
  refresh () {
    if (this._closed) return Promise.resolve()
    if (this._running) return this._running
    // Idle unless the owner says so (Tor carries it, or the dashboard has asked lately): no polling of gossip hosts from the clear IP for nobody.
    if (!this._isActive()) return Promise.resolve()
    this._stopped = false
    this._running = this._round().finally(() => { this._running = null })
    return this._running
  }

  async _round () {
    this.stats.rounds++
    const known = (this._getBridges() || []).filter(b => b && typeof b.url === 'string' && b.url).slice(0, this._o.maxEntries)
    const seen = new Set(known.map(b => b.url))
    const queue = known.filter(b => !this._inflight.has(b.url))
    let active = 0
    const worker = async () => {
      while (queue.length && !this._stopped) {
        const b = queue.shift()
        if (this._inflight.has(b.url)) continue // at most once in flight per peer
        this._inflight.add(b.url)
        active++
        if (active > this.stats.maxInflight) this.stats.maxInflight = active
        try { await this._fetchOne(b) } finally { this._inflight.delete(b.url); active-- }
      }
    }
    await Promise.all(Array.from({ length: Math.max(1, this._o.concurrency) }, worker))
    // Forget bridges that dropped out of the directory long ago.
    const t = this._now()
    for (const [url, e] of this._entries) {
      if (!seen.has(url) && t - (e.fetchedAt || 0) > this._o.pruneMs) { this._entries.delete(url); this._dirty = true }
    }
    if (!this._stopped) await this._refreshCrawler(known)
    this.save()
  }

  _longUnreach (e) {
    const pk = e.pubkeyHex || (e.status && e.status.bridge && e.status.bridge.pubkeyHex)
    if (!pk) return false
    try { return this._isLongUnreachable(pk) === true } catch { return false }
  }

  _probed (b, ok) {
    if (!this._onProbe || !b || !b.pubkeyHex) return
    try { this._onProbe(b, ok) } catch { /* a reporting hook must never break the refresher */ }
  }

  async _fetchOne (b) {
    const t = this._now()
    const prev = this._entries.get(b.url) || { url: b.url, status: null, fetchedAt: 0, error: null, errorAt: null }
    const next = { ...prev, name: b.name || prev.name || null, pubkeyHex: b.pubkeyHex || prev.pubkeyHex || null }
    this.stats.fetches++
    try {
      const res = await this._fetchPeer(b.url + '/status', { signal: AbortSignal.timeout(this._o.timeoutMs), maxBytes: this._o.statusMaxBytes })
      if (!res || !res.ok) throw new Error('HTTP ' + (res ? res.status : '?'))
      const data = await res.json()
      if (!data || typeof data !== 'object' || !data.bridge) throw new Error('not a bridge status')
      let status = data
      if (byteLen(status) > this._o.maxEntryBytes) {
        status = { ...data, peers: { connected: data.peers ? data.peers.connected : 0, list: [] } }
        if (byteLen(status) > this._o.maxEntryBytes) throw new Error('status too large')
      }
      next.status = status
      next.fetchedAt = this._now()
      next.error = null
      next.errorAt = null
      this._probed(b, true)
    } catch (e) {
      this._probed(b, false)
      next.error = String(e && e.message ? e.message : e).slice(0, 200)
      next.errorAt = t
      // The last good status stays (served as stale); fetchedAt is the time of that good answer.
    }
    this._entries.set(b.url, next)
    this._dirty = true
    this._cache = null
    if (this._entries.size > this._o.maxEntries) {
      const oldest = [...this._entries.values()].sort((x, y) => (x.fetchedAt || 0) - (y.fetchedAt || 0))[0]
      if (oldest && oldest.url !== b.url) this._entries.delete(oldest.url)
    }
  }

  async _refreshCrawler (known) {
    if (this._crawlerInflight) return
    this._crawlerInflight = true
    try {
      if (this._localCrawler) {
        try {
          const c = await this._localCrawler()
          if (c) { this._setCrawler('self', c); return }
        } catch { /* fall through to peers */ }
      }
      // No own crawler: the source that answered last time first, then the others, a few attempts a round.
      const cands = known.filter(b => !b.self)
      const order = []
      if (this._crawler && this._crawler.source !== 'self') {
        const s = cands.find(b => b.url === this._crawler.source)
        if (s) order.push(s)
      }
      for (let i = 0; i < cands.length; i++) {
        const b = cands[(this._crawlerCursor + i) % cands.length]
        if (!order.includes(b)) order.push(b)
      }
      let tries = 0
      for (const b of order) {
        if (this._stopped || tries >= 3) break
        const e = this._entries.get(b.url)
        if (e && e.error && !e.status) continue // known unreachable
        tries++
        try {
          const hr = await this._fetchPeer(b.url + '/api/crawler/health', { signal: AbortSignal.timeout(this._o.timeoutMs), maxBytes: this._o.crawlerHealthMaxBytes })
          if (!hr || !hr.ok) continue
          const health = await hr.json()
          if (!health || !health.available) continue
          const pr = await this._fetchPeer(b.url + '/api/crawler/peers', { signal: AbortSignal.timeout(this._o.timeoutMs), maxBytes: this._o.crawlerPeersMaxBytes })
          const pd = pr && pr.ok ? await pr.json() : { peers: [] }
          this._setCrawler(b.url, { health, peers: pd.peers || [] })
          return
        } catch { /* try the next */ }
      }
      this._crawlerCursor = cands.length ? (this._crawlerCursor + 3) % cands.length : 0
    } finally { this._crawlerInflight = false }
  }

  _setCrawler (source, c) {
    const peers = (Array.isArray(c.peers) ? c.peers : []).slice(0, this._o.maxCrawlerPeers).map(cleanCrawlerPeer).filter(Boolean)
    this._crawler = { source, fetchedAt: this._now(), health: cleanCrawlerHealth(c.health), peers }
    this._dirty = true
    this._cache = null
  }

  // ── read side ────────────────────────────────────────

  /**
   * The summary document. entries carry age and stale; self (when given) is first and always fresh.
   * @param {{ self?: object, anonymous?: boolean, filterStatus?: (s:object)=>object, hideUrls?: boolean }} [opts]
   */
  snapshot (opts = {}) {
    const t = this._now()
    const key = (opts.anonymous ? 'a' : 'f') + (opts.hideUrls ? 'h' : '')
    if (this._cache && this._cache.key === key && t - this._cache.at < this._o.snapshotCacheMs) return { ...this._cache.doc, self: opts.self || null }
    const mk = (e) => {
      const age = e.fetchedAt ? Math.max(0, Math.round((t - e.fetchedAt) / 1000)) : null
      const status = e.status ? (opts.filterStatus ? opts.filterStatus(e.status) : e.status) : null
      return {
        ...(opts.hideUrls ? {} : { url: e.url }),
        name: e.name || null,
        pubkeyHex: e.pubkeyHex || (status && status.bridge && status.bridge.pubkeyHex) || null,
        status,
        fetchedAt: e.fetchedAt || null,
        ageSec: age,
        stale: age === null ? true : (t - e.fetchedAt) > this._o.staleMs,
        error: e.error || null,
        // Operator/full view only: the restricted (onion) summary never carries it.
        ...(!opts.anonymous && this._isLongUnreachable ? { longUnreachable: this._longUnreach(e) } : {})
      }
    }
    const bridges = [...this._entries.values()].map(mk)
    const doc = {
      generatedAt: t,
      intervalSec: Math.round(this._o.intervalMs / 1000),
      staleAfterSec: Math.round(this._o.staleMs / 1000),
      bridges,
      crawler: this._crawler ? { source: opts.hideUrls ? null : this._crawler.source, fetchedAt: this._crawler.fetchedAt, ageSec: Math.max(0, Math.round((t - this._crawler.fetchedAt) / 1000)), stale: (t - this._crawler.fetchedAt) > this._o.staleMs * 3, health: this._crawler.health, peers: opts.anonymous ? [] : this._crawler.peers } : null
    }
    const capped = this._capSize(doc)
    this._cache = { key, at: t, doc: capped }
    return { ...capped, self: opts.self || null }
  }

  /** Keep the document under maxResponseBytes: drop peer lists, then crawler peers, then entries from the end. Each entry is measured once. */
  _capSize (doc) {
    const max = this._o.maxResponseBytes
    const sizeOf = (list) => list.map(byteLen)
    let sizes = sizeOf(doc.bridges)
    const baseOf = () => byteLen({ ...doc, bridges: [] })
    let total = baseOf() + sizes.reduce((a, b) => a + b + 1, 0)
    if (total <= max) return doc
    doc.truncated = true
    doc.bridges = doc.bridges.map(b => (b.status && b.status.peers && b.status.peers.list && b.status.peers.list.length ? { ...b, status: { ...b.status, peers: { connected: b.status.peers.connected, list: [] } } } : b))
    sizes = sizeOf(doc.bridges)
    if (doc.crawler) doc.crawler = { ...doc.crawler, peers: doc.crawler.peers.slice(0, 50) }
    total = baseOf() + sizes.reduce((a, b) => a + b + 1, 0)
    while (total > max && doc.bridges.length > 1) { total -= sizes.pop() + 1; doc.bridges.pop() }
    return doc
  }
}
