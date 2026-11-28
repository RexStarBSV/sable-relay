import { createHash } from 'node:crypto'

/**
 * LocalChainTracker: a header chain the bridge has checked itself.
 *
 * It is kept apart from the mesh header relay on purpose. A header enters it only
 * from the BSV P2P client and only if every rule below holds:
 *   1. all six fields are present
 *   2. the 80 bytes rebuilt from them hash to the stated block hash
 *   3. the hash is not above the target that `bits` encodes (proof of work)
 *   4. prevHash is the hash of the validated header one height below, or, for the
 *      first header above the checkpoint, the checkpoint hash
 *   5. the target is at most `maxTargetFactor` times easier than the median target of
 *      the previous 144 validated headers (the first validated header is the reference
 *      while fewer than 144 exist)
 *
 * This is a bound, not the full difficulty rule, and the chain follows the first valid
 * branch it sees, switching only to a strictly longer one (no total-work comparison).
 * Nothing at or below the checkpoint height can be validated.
 */

export const MAINNET_CHECKPOINT = {
  height: 930000,
  hash: '00000000000000001c2e04e4375cfa4b46588aa27795b2c7f8d4d34cb568a382'
}

const WINDOW = 144
const CACHE_MAX = 600
const SIDE_MAX = 2000
const HEX64 = /^[0-9a-f]{64}$/

export class UnknownHeightError extends Error {
  constructor (height) {
    super(`no validated header at height ${height}`)
    this.code = 'UNKNOWN_HEIGHT'
    this.height = height
  }
}

function sha256d (buf) {
  return createHash('sha256').update(createHash('sha256').update(buf).digest()).digest()
}

/** Target encoded by compact `bits`, as a BigInt. Returns null for an invalid encoding. */
export function bitsToTarget (bits) {
  if (!Number.isInteger(bits) || bits < 0 || bits > 0xffffffff) return null
  const exponent = bits >>> 24
  const mantissa = bits & 0x7fffff
  if (bits & 0x800000) return null
  if (mantissa === 0) return null
  const target = exponent <= 3
    ? BigInt(mantissa) >> BigInt(8 * (3 - exponent))
    : BigInt(mantissa) << BigInt(8 * (exponent - 3))
  if (target === 0n || target >= (1n << 256n)) return null
  return target
}

/** The 80 raw header bytes from the six fields (hashes in display order). */
export function headerBytes (h) {
  const b = Buffer.alloc(80)
  b.writeInt32LE(h.version, 0)
  Buffer.from(h.prevHash, 'hex').reverse().copy(b, 4)
  Buffer.from(h.merkleRoot, 'hex').reverse().copy(b, 36)
  b.writeUInt32LE(h.timestamp, 68)
  b.writeUInt32LE(h.bits, 72)
  b.writeUInt32LE(h.nonce, 76)
  return b
}

/** Block hash (display order) of the six fields. */
export function headerHash (h) {
  return Buffer.from(sha256d(headerBytes(h))).reverse().toString('hex')
}

/** Expected hashes for a target: 2^256 / (target + 1). Compact bits that do not decode count as zero work. */
export function workForBits (bits) {
  const t = bitsToTarget(bits)
  return t === null ? 0n : (1n << 256n) / (t + 1n)
}

/**
 * Cheap standalone check of one header: six fields present, the rebuilt 80 bytes hash to the stated hash,
 * and the hash is not above the target `bits` encodes. Does NOT check the link to a chain.
 * @returns {boolean}
 */
export function verifyHeaderPow (h) {
  if (!wellFormed(h)) return false
  let computed
  try { computed = headerHash(h) } catch { return false }
  if (computed !== h.hash) return false
  const target = bitsToTarget(h.bits)
  if (target === null) return false
  return BigInt('0x' + h.hash) <= target
}

function wellFormed (h) {
  if (!h || typeof h !== 'object') return false
  if (!Number.isInteger(h.height) || h.height < 1) return false
  if (typeof h.hash !== 'string' || !HEX64.test(h.hash)) return false
  if (typeof h.prevHash !== 'string' || !HEX64.test(h.prevHash)) return false
  if (typeof h.merkleRoot !== 'string' || !HEX64.test(h.merkleRoot)) return false
  if (!Number.isInteger(h.version) || h.version < -0x80000000 || h.version > 0x7fffffff) return false
  for (const k of ['timestamp', 'bits', 'nonce']) {
    if (!Number.isInteger(h[k]) || h[k] < 0 || h[k] > 0xffffffff) return false
  }
  return true
}

function pick (h) {
  return {
    height: h.height,
    hash: h.hash,
    prevHash: h.prevHash,
    merkleRoot: h.merkleRoot,
    timestamp: h.timestamp,
    bits: h.bits,
    nonce: h.nonce,
    version: h.version
  }
}

export class LocalChainTracker {
  /**
   * @param {object} opts
   * @param {object} opts.store — PersistentStore (validated header methods)
   * @param {{height:number, hash:string, bits?:number}} [opts.checkpoint]
   * @param {number} [opts.maxTargetFactor=4]
   * @param {number} [opts.maxTargetBits] — optional absolute ceiling on any target
   * @param {() => number} [opts.now]
   */
  constructor (opts = {}) {
    this.store = opts.store
    this.checkpoint = opts.checkpoint || MAINNET_CHECKPOINT
    this.maxTargetFactor = BigInt(opts.maxTargetFactor || 4)
    // A header's target may be at most this many times its parent's target (an easing step bound; the full DAA is not rebuilt here).
    this.maxStepFactor = BigInt(opts.maxStepFactor || 2)
    this.maxTarget = opts.maxTargetBits ? bitsToTarget(opts.maxTargetBits) : null
    this._now = opts.now || Date.now
    this._tip = null
    this._cache = new Map()
    this._side = new Map() // hash -> header on a competing branch
    this._queue = Promise.resolve()
    this.validatedAt = 0
    this.rejected = 0
    this.ready = false
  }

  /** Load the stored tip. Call once after the store opens. */
  async load () {
    this._tip = await this.store.getValidatedTip()
    this.ready = true
    return this._tip
  }

  get tip () { return this._tip }

  async _get (height) {
    if (this._cache.has(height)) return this._cache.get(height)
    const h = await this.store.getValidatedHeader(height)
    if (h) this._remember(h)
    return h
  }

  _remember (h) {
    if (this._cache.size >= CACHE_MAX) this._cache.delete(this._cache.keys().next().value)
    this._cache.set(h.height, h)
  }

  /** Serialised: callers may fire and forget. */
  ingest (headers) {
    const run = this._queue.then(() => this._ingest(headers))
    this._queue = run.catch(() => {})
    return run
  }

  async _ingest (headers) {
    if (!this.ready) await this.load()
    const list = (Array.isArray(headers) ? headers : []).filter(h => wellFormed(h))
    this.rejected += (Array.isArray(headers) ? headers.length : 0) - list.length
    list.sort((a, b) => a.height - b.height)
    let accepted = 0
    for (const h of list) {
      const ok = await this._ingestOne(h)
      if (ok === 'dup') continue
      if (ok) accepted++
      else this.rejected++
    }
    if (accepted > 0) this.validatedAt = this._now()
    return accepted
  }

  async _targetCeiling (height) {
    // Reference: median target of up to WINDOW validated headers below `height`.
    const first = this.checkpoint.height + 1
    const from = Math.max(first, height - WINDOW)
    const targets = []
    for (let i = from; i < height; i++) {
      const v = await this._get(i)
      if (!v) break
      targets.push(bitsToTarget(v.bits))
    }
    let ref = null
    if (targets.length >= WINDOW) {
      targets.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      ref = targets[Math.floor(targets.length / 2)]
    } else if (targets.length > 0) {
      ref = targets[0]
    } else if (this.checkpoint.bits) {
      ref = bitsToTarget(this.checkpoint.bits)
    }
    return ref === null ? null : ref * this.maxTargetFactor
  }

  async _ingestOne (h) {
    // 2. hash matches the rebuilt bytes
    let computed
    try { computed = headerHash(h) } catch { return false }
    if (computed !== h.hash) return false
    // 3. proof of work
    const target = bitsToTarget(h.bits)
    if (target === null) return false
    if (BigInt('0x' + h.hash) > target) return false
    if (this.maxTarget !== null && target > this.maxTarget) return false

    if (h.height <= this.checkpoint.height) return false

    const existing = await this._get(h.height)
    if (existing && existing.hash === h.hash) return 'dup' // already validated

    // 4. link
    let onMain = false
    if (h.height === this.checkpoint.height + 1) {
      if (h.prevHash === this.checkpoint.hash) onMain = true
    } else {
      const parent = await this._get(h.height - 1)
      if (parent && parent.hash === h.prevHash) onMain = true
    }
    const sideParent = this._side.get(h.prevHash)
    if (!onMain && !(sideParent && sideParent.height === h.height - 1)) return false

    // 5. plausible difficulty
    const ceiling = await this._targetCeiling(h.height)
    if (ceiling !== null && target > ceiling) return false
    // 5b. one step may not ease the target by more than maxStepFactor over its parent's
    let parentBits = null
    if (h.height === this.checkpoint.height + 1) parentBits = this.checkpoint.bits || null
    else {
      const par = onMain ? await this._get(h.height - 1) : this._side.get(h.prevHash)
      parentBits = par ? par.bits : null
    }
    if (parentBits !== null) {
      const pt = bitsToTarget(parentBits)
      if (pt !== null && target > pt * this.maxStepFactor) return false
    }

    const rec = pick(h)
    const tip = this._tip
    if (onMain && !existing && (!tip || h.height === tip.height + 1)) {
      await this.store.putValidatedHeaders([rec], rec)
      this._remember(rec)
      this._tip = rec
      return true
    }

    // Competing branch: keep it in memory until it is longer than the validated tip.
    if (this._side.size >= SIDE_MAX) this._side.delete(this._side.keys().next().value)
    this._side.set(rec.hash, rec)
    if (tip) await this._reorgTo(rec) // moves the tip only when the branch has strictly more total work
    return true
  }

  /** Does a header's parent exist on the validated chain (by height and hash) or on a kept side branch? */
  async parentKnown (h) {
    if (h.height - 1 === this.checkpoint.height) return h.prevHash === this.checkpoint.hash
    const p = await this._get(h.height - 1)
    if (p && p.hash === h.prevHash) return true
    const sp = this._side.get(h.prevHash)
    return !!sp && sp.height === h.height - 1
  }

  /**
   * Move the tip to the branch ending at branchTip, but only when the branch has STRICTLY more total work than the
   * validated headers it would replace (from the fork point up). Equal work keeps the current tip.
   */
  async _reorgTo (branchTip) {
    const branch = []
    let cur = branchTip
    let forkHeight = null
    while (cur) {
      branch.push(cur)
      let main = null
      if (cur.height - 1 === this.checkpoint.height) {
        main = cur.prevHash === this.checkpoint.hash ? 'cp' : null
      } else {
        const p = await this._get(cur.height - 1)
        main = p && p.hash === cur.prevHash ? p : null
      }
      if (main) { branch.reverse(); forkHeight = cur.height - 1; break }
      const next = this._side.get(cur.prevHash)
      if (!next || next.height !== cur.height - 1) return false
      cur = next
    }
    const tip = this._tip
    if (!tip || forkHeight === null) return false
    if (tip.height - forkHeight > SIDE_MAX) return false
    let branchWork = 0n
    for (const b of branch) branchWork += workForBits(b.bits)
    let mainWork = 0n
    for (let i = forkHeight + 1; i <= tip.height; i++) {
      const m = await this._get(i)
      if (!m) return false
      mainWork += workForBits(m.bits)
    }
    if (branchWork <= mainWork) return false
    await this.store.putValidatedHeaders(branch, branchTip, tip.height)
    for (let i = branchTip.height + 1; i <= tip.height; i++) this._cache.delete(i)
    for (const b of branch) this._remember(b)
    this._tip = branchTip
    for (const b of branch) this._side.delete(b.hash)
    return true
  }

  /** Replay headers already in the old store from the checkpoint upward; stops at the first failure. */
  async replayFromStore (maxHeaders = Infinity) {
    if (!this.ready) await this.load()
    let height = this._tip ? this._tip.height + 1 : this.checkpoint.height + 1
    let added = 0
    while (added < maxHeaders) {
      const batch = []
      for (let i = 0; i < 500; i++) {
        const h = await this.store.getHeader(height + i)
        if (!h) break
        batch.push(h)
      }
      if (batch.length === 0) break
      const n = await this.ingest(batch)
      added += n
      if (n < batch.length) break
      height += batch.length
    }
    return added
  }

  async headerAt (height) {
    if (!Number.isInteger(height) || height <= this.checkpoint.height) return null
    return this._get(height)
  }

  /** SDK ChainTracker interface. Raises UNKNOWN_HEIGHT when no validated header exists. */
  async isValidRootForHeight (root, height) {
    const h = await this.headerAt(height)
    if (!h) throw new UnknownHeightError(height)
    return h.merkleRoot === String(root).toLowerCase()
  }

  async currentHeight () {
    if (!this._tip) throw new UnknownHeightError(this.checkpoint.height)
    return this._tip.height
  }
}
