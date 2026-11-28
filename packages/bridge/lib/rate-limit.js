/**
 * Rate-limiting primitives
 *
 * Used to harden gossip/discovery against floods and amplification: bound how
 * much work a single peer can induce, and bound total outbound dial/probe volume.
 * All functions are time-injectable (pass `now`) so they're deterministically testable.
 */

/** Classic token bucket. `capacity` tokens, refilled at `refillPerSec`. */
export class TokenBucket {
  constructor ({ capacity, refillPerSec, now = Date.now() }) {
    this.capacity = capacity
    this._refillPerMs = refillPerSec / 1000
    this.tokens = capacity
    this._last = now
  }

  /** Take `n` tokens if available. Returns true if granted. */
  take (n = 1, now = Date.now()) {
    const elapsed = Math.max(0, now - this._last)
    this.tokens = Math.min(this.capacity, this.tokens + elapsed * this._refillPerMs)
    this._last = now
    if (this.tokens >= n) { this.tokens -= n; return true }
    return false
  }
}

/** A token bucket per key, created lazily — bounds per-peer work. */
export class KeyedTokenBucket {
  constructor (opts) {
    this._opts = opts
    this._buckets = new Map()
    // prune() existed but nothing called it, so the map grew with every key ever seen. take() now prunes
    // itself at most once per pruneEveryMs, dropping buckets idle longer than maxIdleMs.
    this._pruneEveryMs = opts?.pruneEveryMs ?? 60000
    this._maxIdleMs = opts?.maxIdleMs ?? 600000
    this._lastPrune = opts?.now ?? Date.now()
  }

  take (key, n = 1, now = Date.now()) {
    if (now - this._lastPrune >= this._pruneEveryMs) {
      this.prune(this._maxIdleMs, now)
      this._lastPrune = now
    }
    let b = this._buckets.get(key)
    if (!b) { b = new TokenBucket({ ...this._opts, now }); this._buckets.set(key, b) }
    return b.take(n, now)
  }

  /** Drop buckets idle longer than `maxIdleMs` so the map can't grow unbounded. */
  prune (maxIdleMs = 600000, now = Date.now()) {
    for (const [k, b] of this._buckets) if (now - b._last > maxIdleMs) this._buckets.delete(k)
  }
}

/**
 * Min-interval gate: returns true at most once per `intervalMs` for a given key,
 * recording the fire time on the caller-owned `state` map.
 * @param {Map<string, number>} state
 * @param {string} key
 * @param {number} intervalMs
 * @param {number} [now]
 * @returns {boolean}
 */
export function allowPerKey (state, key, intervalMs, now = Date.now()) {
  const last = state.get(key)
  if (last !== undefined && now - last < intervalMs) return false // a never-seen key is always allowed
  state.set(key, now)
  return true
}
