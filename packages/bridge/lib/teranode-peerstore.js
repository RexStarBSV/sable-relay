import { readFileSync, writeFileSync, renameSync } from 'node:fs'
import { isPublicEndpoint, isReservedIPv6, getProvider } from './ip-diversity.js'

/**
 * Persisted good Teranode peers: peer id, last multiaddr, last success time, hosting-provider label.
 * Kept in a small JSON file (atomic write: temp file then rename), capped at 30 entries by recency.
 * Only public addresses are stored (private, loopback and reserved ones are never dialed from here).
 * A missing or corrupt file gives an empty list and never throws.
 */

export const PEERSTORE_CAP = 30

/**
 * Host and port from a multiaddr string such as /ip4/1.2.3.4/tcp/9905/p2p/<id> or /dns4/h/tcp/9905/p2p/<id>.
 * @param {string} addr
 * @returns {{ proto: string, host: string, port: number|null, peerId: string|null }|null}
 */
export function parseMultiaddr (addr) {
  if (typeof addr !== 'string') return null
  const parts = addr.split('/').filter(Boolean)
  if (parts.length < 2) return null
  const proto = parts[0]
  if (!['ip4', 'ip6', 'dns', 'dns4', 'dns6'].includes(proto)) return null
  const host = parts[1]
  let port = null
  let peerId = null
  for (let i = 2; i < parts.length - 1; i += 2) {
    if (parts[i] === 'tcp') port = Number(parts[i + 1])
    if (parts[i] === 'p2p') peerId = parts[i + 1]
  }
  return { proto, host, port: Number.isInteger(port) ? port : null, peerId }
}

/** Whether a multiaddr points somewhere public (not loopback, private, reserved or localhost). */
export function isPublicMultiaddr (addr) {
  const m = parseMultiaddr(addr)
  if (!m) return false
  if (m.proto === 'ip6') return isReservedIPv6(m.host) === false
  return isPublicEndpoint(`ws://${m.host}:${m.port || 9905}`)
}

/** Hosting-provider label for an address (an IPv4 in the seed table), or null. */
export function asnLabel (addr) {
  const m = parseMultiaddr(addr)
  if (!m || m.proto !== 'ip4') return null
  return getProvider(`ws://${m.host}:${m.port || 9905}`)
}

export class TeranodePeerStore {
  /**
   * @param {string|null} path JSON file; null keeps the list in memory only
   * @param {{ cap?: number, now?: () => number }} [opts]
   */
  constructor (path, opts = {}) {
    this._path = path
    this._cap = opts.cap ?? PEERSTORE_CAP
    this._now = opts.now || Date.now
    /** @type {Array<{ peerId: string, addr: string, lastSuccess: number, asn: string|null }>} */
    this._peers = []
    this._dirty = false
    this._timer = null
  }

  load () {
    if (!this._path) return this._peers
    try {
      const j = JSON.parse(readFileSync(this._path, 'utf8'))
      const list = Array.isArray(j.peers) ? j.peers : []
      this._peers = list
        .filter(p => p && typeof p.peerId === 'string' && typeof p.addr === 'string' && isPublicMultiaddr(p.addr))
        .map(p => ({ peerId: p.peerId, addr: p.addr, lastSuccess: Number(p.lastSuccess) || 0, asn: asnLabel(p.addr) }))
      this._sortAndCap()
    } catch {
      this._peers = []
    }
    return this._peers
  }

  /** Record a successful connection. Returns false if the address is not public. */
  record (peerId, addr) {
    if (!peerId || !isPublicMultiaddr(addr)) return false
    const full = addr.includes('/p2p/') ? addr : `${addr}/p2p/${peerId}`
    const existing = this._peers.find(p => p.peerId === peerId)
    const entry = { peerId, addr: full, lastSuccess: this._now(), asn: asnLabel(full) }
    // Only a new peer or a changed address is a change worth writing; a repeat connect just moves lastSuccess.
    if (!existing || existing.addr !== full) this._dirty = true
    if (existing) Object.assign(existing, entry)
    else this._peers.push(entry)
    this._sortAndCap()
    return true
  }

  /** Write soon if something changed, once per delay however many changes arrive (the timer never keeps the process alive). */
  saveSoon (delayMs = 2000) {
    if (!this._dirty || this._timer) return
    this._timer = setTimeout(() => { this._timer = null; this.flush() }, delayMs)
    if (this._timer.unref) this._timer.unref()
  }

  /** Write now if there are unsaved changes (also cancels a pending timer). */
  flush () {
    if (this._timer) { clearTimeout(this._timer); this._timer = null }
    if (!this._dirty) return false
    const ok = this.save()
    if (ok) this._dirty = false
    return ok
  }

  list () { return [...this._peers] }
  get size () { return this._peers.length }

  /** Atomic write. Returns true on success; never throws. */
  save () {
    if (!this._path) return false
    try {
      const tmp = this._path + '.tmp'
      writeFileSync(tmp, JSON.stringify({ version: 1, savedAt: this._now(), peers: this._peers }))
      renameSync(tmp, this._path)
      return true
    } catch {
      return false
    }
  }

  _sortAndCap () {
    this._peers.sort((a, b) => b.lastSuccess - a.lastSuccess)
    if (this._peers.length > this._cap) this._peers.length = this._cap
  }
}

/**
 * Choose dial targets to fill up to targetPeers. Prefers candidates whose hosting provider is held
 * least often, with a soft cap of maxPerAsn per provider (when only capped providers are left, they are
 * used anyway). Skips peers already connected and addresses the caller marks as recently failed.
 *
 * @param {object} o
 * @param {Array<{ peerId: string, addr: string }>} o.candidates
 * @param {string[]} o.connectedAddrs multiaddrs of current connections
 * @param {Set<string>} o.connectedPeerIds
 * @param {number} o.targetPeers
 * @param {number} [o.maxPerAsn=2]
 * @param {number} [o.max=2] most to return per call
 * @param {(addr: string) => boolean} [o.skip]
 * @returns {Array<{ peerId: string, addr: string, asn: string|null }>}
 */
export function pickFillTargets ({ candidates, connectedAddrs, connectedPeerIds, targetPeers, maxPerAsn = 2, max = 2, skip }) {
  const need = Math.min(max, targetPeers - connectedPeerIds.size)
  if (need <= 0) return []
  const held = new Map()
  const bump = (label) => held.set(label, (held.get(label) || 0) + 1)
  for (const a of connectedAddrs) bump(asnLabel(a) || '?')
  const pool = []
  const seen = new Set()
  for (const c of candidates) {
    if (!c || !c.peerId || !c.addr || seen.has(c.peerId) || connectedPeerIds.has(c.peerId)) continue
    seen.add(c.peerId)
    if (!isPublicMultiaddr(c.addr)) continue
    if (skip && skip(c.addr)) continue
    pool.push({ peerId: c.peerId, addr: c.addr, asn: asnLabel(c.addr) })
  }
  const out = []
  while (out.length < need && pool.length) {
    // lowest held count first; stable on the caller's order (most recent first)
    let bestIdx = 0
    let best = Infinity
    for (let i = 0; i < pool.length; i++) {
      const n = held.get(pool[i].asn || '?') || 0
      const score = n >= maxPerAsn ? 1000 + n : n
      if (score < best) { best = score; bestIdx = i }
    }
    const [pick] = pool.splice(bestIdx, 1)
    out.push(pick)
    bump(pick.asn || '?')
  }
  return out
}
