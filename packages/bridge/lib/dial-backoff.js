/**
 * Failure cache for dial targets, keyed by endpoint.
 *
 * After a failed dial or probe the endpoint is skipped until its retry time. The delay doubles
 * on each further failure, from minMs (1 minute) to maxMs (6 hours). A success clears the entry.
 * The map is bounded: when full, expired entries go first, then the oldest.
 */
export class DialBackoff {
  /**
   * @param {object} [opts]
   * @param {number} [opts.minMs=60000]
   * @param {number} [opts.maxMs=21600000]
   * @param {number} [opts.maxEntries=2000]
   * @param {() => number} [opts.now]
   */
  constructor (opts = {}) {
    this._minMs = opts.minMs ?? 60 * 1000
    this._maxMs = opts.maxMs ?? 6 * 60 * 60 * 1000
    this._maxEntries = opts.maxEntries ?? 2000
    this._now = opts.now || Date.now
    /** @type {Map<string, { failures: number, retryAt: number, lastLogged: boolean }>} */
    this._map = new Map()
  }

  get size () { return this._map.size }

  /** @returns {boolean} true if the endpoint should not be tried yet */
  shouldSkip (endpoint) {
    const e = this._map.get(endpoint)
    return !!e && this._now() < e.retryAt
  }

  /** @returns {number} ms until the endpoint may be tried again (0 if now) */
  waitMs (endpoint) {
    const e = this._map.get(endpoint)
    return e ? Math.max(0, e.retryAt - this._now()) : 0
  }

  /** @returns {number} consecutive failures recorded for the endpoint */
  failures (endpoint) {
    return this._map.get(endpoint)?.failures || 0
  }

  /** Record a failure; returns the new delay in ms. */
  recordFailure (endpoint) {
    const prev = this._map.get(endpoint)
    const failures = (prev?.failures || 0) + 1
    const delay = Math.min(this._minMs * 2 ** (failures - 1), this._maxMs)
    this._map.delete(endpoint) // re-insert so Map order is oldest-first by last failure
    this._map.set(endpoint, { failures, retryAt: this._now() + delay })
    this._trim()
    return delay
  }

  recordSuccess (endpoint) {
    this._map.delete(endpoint)
  }

  _trim () {
    if (this._map.size <= this._maxEntries) return
    const now = this._now()
    for (const [k, v] of this._map) {
      if (this._map.size <= this._maxEntries) return
      if (v.retryAt <= now) this._map.delete(k)
    }
    for (const k of this._map.keys()) {
      if (this._map.size <= this._maxEntries) return
      this._map.delete(k)
    }
  }
}

/**
 * Logs a message once per key (bounded), used for "skipping onion endpoint, no Tor".
 */
export class LogOnce {
  constructor (max = 500) { this._seen = new Set(); this._max = max }
  /** @returns {boolean} true the first time a key is seen */
  first (key) {
    if (this._seen.has(key)) return false
    if (this._seen.size >= this._max) this._seen.delete(this._seen.values().next().value)
    this._seen.add(key)
    return true
  }
}
