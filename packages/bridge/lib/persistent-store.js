import { Level } from 'level'
import { EventEmitter } from 'node:events'
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import { mkdir, writeFile, readFile, rename } from 'node:fs/promises'

/**
 * PersistentStore — LevelDB-backed storage for bridge state.
 *
 * Stores headers, transactions, and arbitrary metadata in sublevel
 * namespaces. Replaces the in-memory Maps used by HeaderRelay and
 * TxRelay with durable storage that survives restarts.
 *
 * Sublevels:
 *   headers    — height → { height, hash, prevHash }
 *   txs        — txid → rawHex
 *   txSeen     — txid → ms epoch the body was stored (drives pruneTxBodies)
 *   utxos      — txid:vout → { txid, vout, satoshis, scriptHex, address, spent }
 *   meta       — key → value (bestHeight, bestHash, etc.)
 *   watched    — txid → { txid, address, direction, timestamp }
 *
 * Events:
 *   'open'  — store ready
 *   'error' — LevelDB error
 */
export class PersistentStore extends EventEmitter {
  /**
   * @param {string} dataDir — directory for the LevelDB database
   */
  constructor (dataDir, opts = {}) {
    super()
    const num = (v, d) => (Number.isFinite(v) && v > 0 ? v : d)
    this._txPrune = {
      txsMaxBytes: num(opts.txsMaxBytes, 134217728),
      txsMaxCount: num(opts.txsMaxCount, 5000),
      confirmedGraceMs: num(opts.txConfirmedGraceMs, 3600000),
      unconfirmedMaxAgeMs: num(opts.txUnconfirmedMaxAgeMs, 259200000)
    }
    this.dbPath = join(dataDir, 'bridge.db')
    this.db = null
    this._headers = null
    this._txs = null // legacy hex-text store, kept only for migration reads + cleanup
    this._txsBin = null
    this._txSeen = null
    this._utxos = null
    this._meta = null
    this._watched = null
    this._hashIndex = null
    this._inscriptions = null
    this._inscriptionIdx = null
    this._txStatus = null
    this._txBlock = null
    this._content = null
    this._tokens = null
    this._paymentReceipts = null
    this._spentInputs = null
    this._vheaders = null
    this._contentDir = join(dataDir, 'content')
  }

  /** Open the database and create sublevels. */
  async open () {
    let retried = false
    while (true) {
      try {
        this.db = new Level(this.dbPath, { valueEncoding: 'json' })
        await this.db.open()
        this._headers = this.db.sublevel('headers', { valueEncoding: 'json' })
        this._txs = this.db.sublevel('txs', { valueEncoding: 'utf8' })
        this._txsBin = this.db.sublevel('txsBin', { valueEncoding: 'buffer' })
        this._txSeen = this.db.sublevel('txSeen', { valueEncoding: 'json' })
        this._utxos = this.db.sublevel('utxos', { valueEncoding: 'json' })
        this._meta = this.db.sublevel('meta', { valueEncoding: 'json' })
        this._watched = this.db.sublevel('watched', { valueEncoding: 'json' })
        this._hashIndex = this.db.sublevel('hashIndex', { valueEncoding: 'json' })
        this._inscriptions = this.db.sublevel('inscriptions', { valueEncoding: 'json' })
        this._inscriptionIdx = this.db.sublevel('inscIdx', { valueEncoding: 'json' })
        this._txStatus = this.db.sublevel('txStatus', { valueEncoding: 'json' })
        this._txBlock = this.db.sublevel('txBlock', { valueEncoding: 'json' })
        this._content = this.db.sublevel('content', { valueEncoding: 'json' })
        this._tokens = this.db.sublevel('tokens', { valueEncoding: 'json' })
        this._paymentReceipts = this.db.sublevel('payment_receipts', { valueEncoding: 'json' })
        this._spentInputs = this.db.sublevel('spentInputs', { valueEncoding: 'json' })
        this._vheaders = this.db.sublevel('vheaders', { valueEncoding: 'json' })
        await mkdir(this._contentDir, { recursive: true })
        try {
          await this._migrateTxBodies()
        } catch (migErr) {
          try { await this.db.close() } catch {}
          throw migErr
        }
        this.emit('open')
        break
      } catch (err) {
        // Auto-heal corrupted database (once)
        const isCorruption = err.message && (
          err.message.includes('Corruption') ||
          err.message.includes('missing files') ||
          err.message.includes('MANIFEST') ||
          err.message.includes('bad magic number') ||
          err.message.includes('sstable') ||
          err.message.includes('LOCK')
        )
        if (isCorruption && !retried) {
          console.error(`[WARNING] Database corruption detected: ${err.message}`)
          console.error(`[WARNING] PID:${process.pid} - Renaming corrupted DB and rebuilding from P2P`)
          const badDbPath = `${this.dbPath}.bad-${Date.now()}`
          try {
            await rename(this.dbPath, badDbPath)
            console.log(`[RECOVERY] Corrupted DB moved to: ${badDbPath}`)
            console.log(`[RECOVERY] Creating fresh DB - will rebuild from P2P peers`)
            retried = true
            continue
          } catch (renameErr) {
            console.error(`[FATAL] Failed to rename corrupted DB: ${renameErr.message}`)
            throw err
          }
        }
        throw err
      }
    }
  }

  /** Close the database. */
  async close () {
    if (this.db) await this.db.close()
  }

  // ── Headers ──────────────────────────────────────────────

  /**
   * Store a header by height (with hash index).
   * @param {{ height: number, hash: string, prevHash: string, merkleRoot?: string, timestamp?: number, bits?: number, nonce?: number, version?: number }} header
   */
  async putHeader (header) {
    await this._headers.put(String(header.height), header)
    if (header.hash) {
      await this._hashIndex.put(header.hash, header.height)
    }
  }

  /**
   * Store multiple headers in a batch (with hash index).
   * @param {Array<{ height: number, hash: string, prevHash: string, merkleRoot?: string, timestamp?: number, bits?: number, nonce?: number, version?: number }>} headers
   */
  async putHeaders (headers) {
    const headerOps = headers.map(h => ({
      type: 'put',
      key: String(h.height),
      value: h
    }))
    await this._headers.batch(headerOps)
    const hashOps = headers.filter(h => h.hash).map(h => ({
      type: 'put',
      key: h.hash,
      value: h.height
    }))
    if (hashOps.length > 0) {
      await this._hashIndex.batch(hashOps)
    }
  }

  // ── Validated headers (chain tracker) ───────────────────

  /**
   * Write validated headers and the new tip in one atomic batch.
   * @param {object[]} headers
   * @param {object} tip
   */
  async putValidatedHeaders (headers, tip, dropAbove = null) {
    const ops = headers.map(h => ({ type: 'put', sublevel: this._vheaders, key: String(h.height), value: h }))
    // A branch that wins on total work can end below the old tip: the old headers above it are gone.
    if (dropAbove && tip) for (let i = tip.height + 1; i <= dropAbove; i++) ops.push({ type: 'del', sublevel: this._vheaders, key: String(i) })
    if (tip) ops.push({ type: 'put', sublevel: this._meta, key: 'vtip', value: tip })
    await this.db.batch(ops)
  }

  async getValidatedHeader (height) {
    const val = await this._vheaders.get(String(height))
    return val !== undefined ? val : null
  }

  async getValidatedTip () {
    const val = await this._meta.get('vtip')
    return val !== undefined ? val : null
  }

  /**
   * Get a header by height.
   * @param {number} height
   * @returns {Promise<{ height: number, hash: string, prevHash: string }|null>}
   */
  async getHeader (height) {
    const val = await this._headers.get(String(height))
    return val !== undefined ? val : null
  }

  /**
   * Get a header by block hash.
   * @param {string} hash
   * @returns {Promise<object|null>}
   */
  async getHeaderByHash (hash) {
    const height = await this._hashIndex.get(hash)
    if (height === undefined) return null
    return this.getHeader(height)
  }

  /**
   * Verify a merkle proof against a stored block header.
   * @param {string} txHash — transaction hash (hex, display order)
   * @param {string[]} merkleProof — sibling hashes in the merkle path
   * @param {number} txIndex — transaction index in the block
   * @param {string} blockHash — block hash to verify against
   * @returns {Promise<{ verified: boolean, blockHeight: number, blockTimestamp: number }>}
   */
  async verifyMerkleProof (txHash, merkleProof, txIndex, blockHash) {
    const header = await this.getHeaderByHash(blockHash)
    if (!header) {
      throw new Error(`Block ${blockHash} not found in header chain`)
    }
    if (!header.merkleRoot) {
      throw new Error(`Header at height ${header.height} has no merkleRoot stored`)
    }

    // Compute merkle root from proof
    let hash = Buffer.from(txHash, 'hex').reverse()
    let index = txIndex

    for (const proofHash of merkleProof) {
      const sibling = Buffer.from(proofHash, 'hex').reverse()
      const combined = (index % 2 === 0)
        ? Buffer.concat([hash, sibling])
        : Buffer.concat([sibling, hash])
      hash = doubleSha256(combined)
      index = Math.floor(index / 2)
    }

    const calculatedRoot = hash.reverse().toString('hex')

    if (calculatedRoot !== header.merkleRoot) {
      throw new Error('Merkle proof verification failed')
    }

    return {
      verified: true,
      blockHash: header.hash,
      blockHeight: header.height,
      blockTimestamp: header.timestamp
    }
  }

  // ── Transactions ─────────────────────────────────────────

  /**
   * One-time, resumable copy-then-flip migration of tx bodies from the legacy hex-text
   * `txs` sublevel to the binary `txsBin` sublevel. Runs inside open(), before 'open'.
   * Phase 1 copies + verifies (source untouched); Phase 2 deletes the old entries and compacts.
   */
  async _migrateTxBodies () {
    if ((await this.getMeta('txsBinMigration')) !== 'done') {
      let batch = []
      let copied = 0
      let invalid = 0
      const flush = async () => {
        if (batch.length) await this.db.batch(batch)
        batch = []
      }
      for await (const [txid, hex] of this._txs.iterator()) {
        if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
          invalid++
          console.error(`[WARNING] tx-store migration: stored body for ${txid} is not valid hex; NOT copied`)
          continue
        }
        batch.push({ type: 'put', sublevel: this._txsBin, key: txid, value: Buffer.from(hex, 'hex') })
        copied++
        if (batch.length >= 1000) await flush()
      }
      await flush()
      if (invalid > 0) {
        throw new Error(`tx-store migration FAILED: ${invalid} stored tx bodies are not valid hex; migration not marked done`)
      }
      await this._afterTxsBinCopy()
      let oldCount = 0
      for await (const _k of this._txs.keys()) oldCount++ // eslint-disable-line no-unused-vars
      let newCount = 0
      for await (const _k of this._txsBin.keys()) newCount++ // eslint-disable-line no-unused-vars
      if (newCount !== oldCount || oldCount !== copied) {
        throw new Error(`tx-store migration FAILED: count mismatch (txs=${oldCount}, copied=${copied}, txsBin=${newCount}); migration not marked done`)
      }
      // Full round-trip verification of EVERY entry before the destructive Phase 2: the old
      // `txs` is the only copy of the original hex, so a value corruption on any entry (not just
      // a sampled one) must be caught here, or the source is destroyed with a bad binary copy.
      let verified = 0
      for await (const [txid, hex] of this._txs.iterator()) {
        const buf = await this._safeGet(this._txsBin, txid)
        if (!buf || Buffer.from(buf).toString('hex') !== hex.toLowerCase()) {
          throw new Error(`tx-store migration FAILED: round-trip mismatch for ${txid}; migration not marked done`)
        }
        verified++
      }
      if (verified !== copied) {
        throw new Error(`tx-store migration FAILED: verified ${verified} != copied ${copied}; migration not marked done`)
      }
      await this._meta.put('txsBinMigration', 'done')
      console.log(`[tx-store] migrated ${copied} tx bodies to binary (verified)`)
    }
    if ((await this.getMeta('txsOldDeleted')) !== 'done') {
      let ops = []
      let removed = 0
      for await (const txid of this._txs.keys()) {
        ops.push({ type: 'del', sublevel: this._txs, key: txid })
        removed++
        if (ops.length >= 1000) { await this.db.batch(ops); ops = [] }
      }
      if (ops.length) await this.db.batch(ops)
      if (typeof this.db.compactRange === 'function') {
        await this.db.compactRange('!txs!', '!txs"')
      } else {
        console.log('[tx-store] compactRange unavailable; on-disk reclaim of old txs deferred')
      }
      await this._meta.put('txsOldDeleted', 'done')
      if (removed) console.log(`[tx-store] removed ${removed} legacy hex tx bodies and compacted`)
    }
  }

  /** Test seam: runs between the Phase 1 copy and its verification. No-op in production. */
  async _afterTxsBinCopy () {}

  /**
   * Store a raw transaction.
   * @param {string} txid
   * @param {string} rawHex
   */
  async putTx (txid, rawHex) {
    if (typeof rawHex !== 'string' || rawHex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(rawHex)) {
      throw new TypeError(`putTx: rawHex for ${txid} must be an even-length hex string`)
    }
    await this.db.batch([
      { type: 'put', sublevel: this._txsBin, key: txid, value: Buffer.from(rawHex, 'hex') },
      { type: 'put', sublevel: this._txSeen, key: txid, value: Date.now() }
    ])
  }

  /**
   * Get a raw transaction by txid.
   * @param {string} txid
   * @returns {Promise<string|null>} rawHex or null
   */
  async getTx (txid) {
    const val = await this._txsBin.get(txid)
    return val !== undefined ? Buffer.from(val).toString('hex') : null
  }

  /**
   * Delete a raw transaction from local store (after blockchain confirmation).
   * @param {string} txid
   */
  async deleteTx (txid) {
    try {
      await this.db.batch([
        { type: 'del', sublevel: this._txsBin, key: txid },
        { type: 'del', sublevel: this._txSeen, key: txid }
      ])
    } catch {}
  }

  /**
   * Evict stale raw-tx bodies from the persistent `txsBin` sublevel. Touches ONLY txsBin + txSeen.
   * Never evicts a tx that is watched or backs a stored UTXO. Evicts a body when it is
   * confirmed (txBlock) and older than confirmedGraceMs, or unconfirmed and older than
   * unconfirmedMaxAgeMs; then a backstop cap (bytes/count) evicts oldest non-protected
   * entries (confirmed by lowest height first, then unconfirmed by oldest seenAt).
   * Bodies with no txSeen (pre-existing backlog) are stamped now, so they age from this sweep.
   * @param {object} [opts] txsMaxBytes, txsMaxCount, confirmedGraceMs, unconfirmedMaxAgeMs, now, log
   * @returns {Promise<{evicted:number, reclaimedBytes:number, remaining:number}>}
   */
  async pruneTxBodies (opts = {}) {
    const cfg = { ...this._txPrune, ...opts }
    const now = Number.isFinite(opts.now) ? opts.now : Date.now()
    const log = opts.log === undefined ? console.log : opts.log

    const protectedIds = new Set()
    for await (const [key, value] of this._watched.iterator()) {
      const id = value && typeof value.txid === 'string' ? value.txid : key.slice(key.lastIndexOf(':') + 1)
      protectedIds.add(id)
    }
    for await (const [, utxo] of this._utxos.iterator()) {
      if (utxo && utxo.txid) protectedIds.add(utxo.txid)
    }

    const entries = []
    let totalBytes = 0
    const stamps = []
    for await (const [txid, body] of this._txsBin.iterator()) {
      const size = body.length
      totalBytes += size
      let seenAt = await this._safeGet(this._txSeen, txid)
      if (!Number.isFinite(seenAt)) {
        seenAt = now
        stamps.push({ type: 'put', sublevel: this._txSeen, key: txid, value: now })
      }
      const blk = await this._safeGet(this._txBlock, `tx!${txid}`)
      const confirmed = blk !== undefined && blk !== null
      entries.push({ txid, size, seenAt, confirmed, height: confirmed && Number.isFinite(blk.height) ? blk.height : 0, prot: protectedIds.has(txid) })
    }
    if (stamps.length) await this.db.batch(stamps)

    const evict = new Set()
    let count = entries.length
    let bytes = totalBytes
    let reclaimed = 0
    const drop = (e) => {
      if (evict.has(e.txid)) return
      evict.add(e.txid)
      count--
      bytes -= e.size
      reclaimed += e.size
    }

    for (const e of entries) {
      if (e.prot) continue
      if (e.confirmed ? now - e.seenAt > cfg.confirmedGraceMs : now - e.seenAt > cfg.unconfirmedMaxAgeMs) drop(e)
    }

    if (bytes > cfg.txsMaxBytes || count > cfg.txsMaxCount) {
      const cands = entries.filter(e => !e.prot && !evict.has(e.txid))
      cands.sort((a, b) => (a.confirmed !== b.confirmed)
        ? (a.confirmed ? -1 : 1)
        : (a.confirmed ? a.height - b.height : a.seenAt - b.seenAt) || a.seenAt - b.seenAt)
      for (const e of cands) {
        if (bytes <= cfg.txsMaxBytes && count <= cfg.txsMaxCount) break
        drop(e)
      }
    }

    if (evict.size) {
      const ops = []
      for (const txid of evict) {
        ops.push({ type: 'del', sublevel: this._txsBin, key: txid })
        ops.push({ type: 'del', sublevel: this._txSeen, key: txid })
      }
      await this.db.batch(ops)
    }
    const protCount = entries.reduce((n, e) => n + (e.prot ? 1 : 0), 0)
    const confCount = entries.reduce((n, e) => n + (e.confirmed ? 1 : 0), 0)
    if (typeof log === 'function') {
      log(`[tx-store] pruned: evicted ${evict.size} bodies (~${(reclaimed / 1048576).toFixed(1)} MB), ${count} remaining of ${entries.length} (${protCount} protected, ${confCount} confirmed, ~${(totalBytes / 1048576).toFixed(1)} MB bodies)`)
    }
    return { evicted: evict.size, reclaimedBytes: reclaimed, remaining: count, protected: protCount, confirmed: confCount, totalBytes }
  }

  /**
   * Iterate all stored txids (for cleanup).
   * @returns {AsyncIterable<string>} txid keys
   */
  async * listTxIds () {
    for await (const key of this._txsBin.keys()) {
      yield key
    }
  }

  /**
   * Check if a transaction exists.
   * @param {string} txid
   * @returns {Promise<boolean>}
   */
  async hasTx (txid) {
    return (await this.getTx(txid)) !== null
  }

  // ── UTXOs ────────────────────────────────────────────────

  /**
   * Store a UTXO.
   * @param {{ txid: string, vout: number, satoshis: number, scriptHex: string, address: string }} utxo
   */
  async putUtxo (utxo) {
    const key = `${utxo.txid}:${utxo.vout}`
    await this._utxos.put(key, { ...utxo, spent: false, addedAt: Date.now() })
  }

  /**
   * Mark a UTXO as spent.
   * @param {string} txid
   * @param {number} vout
   */
  async spendUtxo (txid, vout) {
    const key = `${txid}:${vout}`
    const utxo = await this._utxos.get(key)
    if (utxo === undefined) return
    utxo.spent = true
    await this._utxos.put(key, utxo)
  }

  /**
   * Delete a UTXO record entirely (for ghost cleanup).
   * @param {string} txid
   * @param {number} vout
   */
  async deleteUtxo (txid, vout) {
    const key = `${txid}:${vout}`
    try { await this._utxos.del(key) } catch {}
  }

  /**
   * List unique txids from all unspent UTXOs (for cleanup validation).
   * @returns {Promise<string[]>}
   */
  async listUnspentUtxoTxIds () {
    const txids = new Set()
    for await (const [, utxo] of this._utxos.iterator()) {
      if (!utxo.spent) txids.add(utxo.txid)
    }
    return [...txids]
  }

  /**
   * Get all unspent UTXOs for a given txid (for cleanup).
   * @param {string} txid
   * @returns {Promise<Array<{ txid: string, vout: number }>>}
   */
  async getUnspentByTxId (txid) {
    const utxos = []
    for await (const [, utxo] of this._utxos.iterator()) {
      if (!utxo.spent && utxo.txid === txid) utxos.push(utxo)
    }
    return utxos
  }

  /**
   * Get all unspent UTXOs.
   * @returns {Promise<Array<{ txid: string, vout: number, satoshis: number, scriptHex: string, address: string }>>}
   */
  async getUnspentUtxos () {
    const utxos = []
    for await (const [, utxo] of this._utxos.iterator()) {
      if (!utxo.spent) utxos.push(utxo)
    }
    return utxos
  }

  /**
   * Get unspent UTXOs for a specific address.
   * @param {string} address
   * @returns {Promise<Array<{ txid: string, vout: number, satoshis: number, scriptHex: string, address: string }>>}
   */
  async getUnspentByAddress (address) {
    const utxos = []
    for await (const [, utxo] of this._utxos.iterator()) {
      if (!utxo.spent && utxo.address === address) utxos.push(utxo)
    }
    return utxos
  }

  /**
   * Get total unspent balance in satoshis.
   * @returns {Promise<number>}
   */
  async getBalance () {
    let total = 0
    for await (const [, utxo] of this._utxos.iterator()) {
      if (!utxo.spent) total += utxo.satoshis
    }
    return total
  }

  // ── Spent inputs (broadcast-time negative cache) ───────

  /**
   * Mark a UTXO as spent by a broadcast tx (first-writer-wins).
   * @param {string} txid — the UTXO's txid being spent
   * @param {number} vout — the UTXO's output index being spent
   * @param {string} spentByTxid — the spending tx's txid
   */
  async markInputSpent (txid, vout, spentByTxid) {
    const key = `${txid}:${vout}`
    try {
      const existing = await this._spentInputs.get(key)
      if (existing) return // first-writer-wins
    } catch {}
    await this._spentInputs.put(key, { spentByTxid, timestamp: Date.now() })
  }

  /**
   * Check if a UTXO has been marked as spent by a local broadcast.
   * @param {string} txid
   * @param {number} vout
   * @returns {Promise<boolean>}
   */
  async isInputSpent (txid, vout) {
    const key = `${txid}:${vout}`
    try {
      const entry = await this._spentInputs.get(key)
      return !!entry
    } catch {
      return false
    }
  }

  /**
   * Get the spent-input entry for a UTXO marked spent by a local broadcast.
   * Returns the spending txid so callers (e.g. the /spent endpoint) can report it.
   * @param {string} txid
   * @param {number} vout
   * @returns {Promise<{ spentByTxid: string, timestamp: number } | null>}
   */
  async getSpentInput (txid, vout) {
    const key = `${txid}:${vout}`
    try {
      return await this._spentInputs.get(key)
    } catch {
      return null
    }
  }

  /**
   * Clear a false spent-input entry (e.g. when GP confirms UTXO is unspent).
   * @param {string} txid
   * @param {number} vout
   */
  async clearSpentInput (txid, vout) {
    const key = `${txid}:${vout}`
    try { await this._spentInputs.del(key) } catch {}
  }

  /**
   * Prune spent input entries older than maxAgeMs (default 2 hours).
   * @param {number} [maxAgeMs=7200000]
   */
  async pruneSpentInputs (maxAgeMs = 7200000) {
    const cutoff = Date.now() - maxAgeMs
    const batch = this._spentInputs.batch()
    for await (const [key, entry] of this._spentInputs.iterator()) {
      if (entry.timestamp < cutoff) batch.del(key)
    }
    await batch.write()
  }

  // ── Watched address matches ──────────────────────────────

  /**
   * Store a watched-address match (a tx that touched a watched address).
   * @param {{ txid: string, address: string, direction: 'in'|'out', timestamp: number }} match
   */
  async putWatchedTx (match) {
    const key = `${match.address}:${match.txid}`
    await this._watched.put(key, match)
  }

  /**
   * Get all watched-address matches for an address.
   * @param {string} address
   * @returns {Promise<Array>}
   */
  async getWatchedTxs (address) {
    const matches = []
    for await (const [key, value] of this._watched.iterator()) {
      if (key.startsWith(`${address}:`)) {
        matches.push(value)
      }
    }
    return matches
  }

  // ── Metadata ─────────────────────────────────────────────

  /**
   * Store a metadata value.
   * @param {string} key
   * @param {*} value — any JSON-serializable value
   */
  async putMeta (key, value) {
    await this._meta.put(key, value)
  }

  /**
   * Get a metadata value.
   * @param {string} key
   * @param {*} [defaultValue=null]
   * @returns {Promise<*>}
   */
  async getMeta (key, defaultValue = null) {
    const val = await this._meta.get(key)
    return val !== undefined ? val : defaultValue
  }
  // ── Tx Status + Block Mapping ───────────────────────────

  /**
   * Set or update tx lifecycle state.
   * @param {string} txid
   * @param {'mempool'|'confirmed'|'orphaned'|'dropped'} state
   * @param {object} [meta] — optional fields: blockHash, height, source
   */
  async updateTxStatus (txid, state, meta = {}) {
    const key = `s!${txid}`
    const now = Date.now()
    let existing = null
    try {
      const val = await this._txStatus.get(key)
      if (val !== undefined) existing = val
    } catch {}

    const record = existing || { firstSeen: now }
    record.state = state
    record.lastSeen = now
    record.updatedAt = now
    if (meta.blockHash) record.blockHash = meta.blockHash
    if (meta.height !== undefined) record.height = meta.height
    if (meta.source) record.source = meta.source

    const batch = [{ type: 'put', key, value: record }]

    // Maintain mempool secondary index
    if (state === 'mempool') {
      batch.push({ type: 'put', key: `mempool!${txid}`, value: 1 })
    } else if (existing?.state === 'mempool') {
      batch.push({ type: 'del', key: `mempool!${txid}` })
    }

    await this._txStatus.batch(batch)
    return record
  }

  /**
   * Get tx lifecycle state.
   * @param {string} txid
   * @returns {Promise<object|null>}
   */
  async getTxStatus (txid) {
    try {
      const val = await this._txStatus.get(`s!${txid}`)
      return val !== undefined ? val : null
    } catch { return null }
  }

  /**
   * Confirm a tx — atomic batch: txBlock + reverse index + txStatus update.
   * @param {string} txid
   * @param {string} blockHash
   * @param {number} height
   * @param {{ nodes: string[], index: number }|null} proof
   */
  async confirmTx (txid, blockHash, height, proof = null) {
    const now = Date.now()
    const blockRecord = { blockHash, height, confirmedAt: now, verified: !!proof }
    if (proof) blockRecord.proof = proof

    // Atomic batch across txBlock + txStatus
    const txBlockBatch = [
      { type: 'put', key: `tx!${txid}`, value: blockRecord },
      { type: 'put', key: `block!${blockHash}!tx!${txid}`, value: 1 }
    ]
    await this._txBlock.batch(txBlockBatch)

    await this.updateTxStatus(txid, 'confirmed', { blockHash, height })
    this.emit('tx:confirmed', { txid, blockHash, height })
  }

  /**
   * Get tx block placement.
   * @param {string} txid
   * @returns {Promise<object|null>}
   */
  async getTxBlock (txid) {
    try {
      const val = await this._txBlock.get(`tx!${txid}`)
      return val !== undefined ? val : null
    } catch { return null }
  }

  /**
   * Handle reorg — mark all txs in disconnected block as orphaned.
   * @param {string} blockHash — the disconnected block hash
   * @returns {Promise<string[]>} list of affected txids
   */
  async handleReorg (blockHash) {
    const affected = []
    const prefix = `block!${blockHash}!tx!`

    // Find all txids in this block via reverse index
    for await (const [key] of this._txBlock.iterator({ gte: prefix, lt: prefix + '~' })) {
      const txid = key.slice(prefix.length)
      affected.push(txid)
    }

    // Mark each as orphaned + clean up block associations
    for (const txid of affected) {
      await this.updateTxStatus(txid, 'orphaned', { blockHash })
      await this._txBlock.del(`tx!${txid}`)
      await this._txBlock.del(`block!${blockHash}!tx!${txid}`)
    }

    return affected
  }

  // ── Content-Addressed Storage ───────────────────────────

  static CAS_THRESHOLD = 4096 // 4KB — below this, inline in LevelDB

  /**
   * Store content bytes via CAS. Small content inline, large to filesystem.
   * @param {string} hexContent — hex-encoded content bytes
   * @param {string} [mime] — content type
   * @returns {Promise<{ contentHash: string, contentLen: number, contentPath: string|null, inline: boolean }>}
   */
  async putContent (hexContent, mime) {
    const buf = Buffer.from(hexContent, 'hex')
    const contentHash = createHash('sha256').update(buf).digest('hex')
    const contentLen = buf.length
    const inline = contentLen < PersistentStore.CAS_THRESHOLD

    const record = { len: contentLen, mime: mime || null, createdAt: Date.now() }

    if (inline) {
      record.inline = hexContent
      record.path = null
    } else {
      const dir = join(this._contentDir, contentHash.slice(0, 2))
      const filePath = join(dir, contentHash)
      await mkdir(dir, { recursive: true })
      await writeFile(filePath, buf)
      record.path = filePath
    }

    await this._content.put(`c!${contentHash}`, record)
    return { contentHash, contentLen, contentPath: record.path, inline }
  }

  /**
   * Get content bytes by hash.
   * @param {string} contentHash
   * @returns {Promise<Buffer|null>}
   */
  async getContentBytes (contentHash) {
    let record
    try {
      const val = await this._content.get(`c!${contentHash}`)
      if (val === undefined) return null
      record = val
    } catch { return null }

    if (record.inline) {
      return Buffer.from(record.inline, 'hex')
    }
    if (record.path) {
      try { return await readFile(record.path) } catch { return null }
    }
    return null
  }

  /**
   * Get content metadata by hash.
   * @param {string} contentHash
   * @returns {Promise<object|null>}
   */
  async getContentMeta (contentHash) {
    try {
      const val = await this._content.get(`c!${contentHash}`)
      return val !== undefined ? val : null
    } catch { return null }
  }

  // ── Token Tracking (BSV-20) ─────────────────────────────

  /**
   * Process a BSV-20 token operation (confirmed-only).
   * Uses atomic batch() for all writes. Keyed by scriptHash for owner identity.
   * @param {{ op: string, tick: string, amt: string, ownerScriptHash: string, address: string|null, txid: string, height: number, blockHash: string }} params
   * @returns {Promise<{ valid: boolean, reason?: string }>}
   */
  async processTokenOp ({ op, tick, amt, ownerScriptHash, address, txid, height, blockHash }) {
    const tickNorm = tick.toLowerCase().trim()

    if (op === 'deploy') {
      // Only first deploy counts (chain-ordered by height)
      const existing = await this._safeGet(this._tokens, `tick!${tickNorm}`)
      if (existing) return { valid: false, reason: 'already deployed' }

      const parsed = typeof amt === 'object' ? amt : {}
      const batch = [
        { type: 'put', key: `tick!${tickNorm}`, value: {
          tick: tickNorm, max: parsed.max || '0', lim: parsed.lim || '0',
          dec: parsed.dec || '0', deployer: ownerScriptHash, deployerAddr: address,
          deployTxid: txid, deployHeight: height, totalMinted: '0'
        }},
        { type: 'put', key: `op!${String(height).padStart(10, '0')}!${txid}!deploy`, value: {
          tick: tickNorm, op: 'deploy', ownerScriptHash, valid: true
        }}
      ]
      await this._tokens.batch(batch)
      return { valid: true }
    }

    if (op === 'mint') {
      const deploy = await this._safeGet(this._tokens, `tick!${tickNorm}`)
      if (!deploy) return { valid: false, reason: 'token not deployed' }

      const mintAmt = BigInt(amt || '0')
      if (mintAmt <= 0n) return { valid: false, reason: 'invalid amount' }
      if (deploy.lim !== '0' && mintAmt > BigInt(deploy.lim)) return { valid: false, reason: 'exceeds mint limit' }

      const newTotal = BigInt(deploy.totalMinted) + mintAmt
      if (deploy.max !== '0' && newTotal > BigInt(deploy.max)) return { valid: false, reason: 'exceeds max supply' }

      // Credit owner balance
      const balKey = `bal!${tickNorm}!owner!${ownerScriptHash}`
      const existing = await this._safeGet(this._tokens, balKey) || { confirmed: '0' }
      const newBal = (BigInt(existing.confirmed) + mintAmt).toString()

      const batch = [
        { type: 'put', key: `tick!${tickNorm}`, value: { ...deploy, totalMinted: newTotal.toString() } },
        { type: 'put', key: balKey, value: { confirmed: newBal, updatedAt: Date.now() } },
        { type: 'put', key: `op!${String(height).padStart(10, '0')}!${txid}!mint`, value: {
          tick: tickNorm, op: 'mint', amt: amt, ownerScriptHash, valid: true
        }}
      ]
      await this._tokens.batch(batch)
      return { valid: true }
    }

    // Transfers deferred to Phase 2
    return { valid: false, reason: 'transfers not yet supported' }
  }

  /**
   * Get token deploy info.
   * @param {string} tick
   * @returns {Promise<object|null>}
   */
  async getToken (tick) {
    return this._safeGet(this._tokens, `tick!${tick.toLowerCase().trim()}`)
  }

  /**
   * Get token balance for an owner.
   * @param {string} tick
   * @param {string} ownerScriptHash
   * @returns {Promise<string>} balance as string
   */
  async getTokenBalance (tick, ownerScriptHash) {
    const record = await this._safeGet(this._tokens, `bal!${tick.toLowerCase().trim()}!owner!${ownerScriptHash}`)
    return record ? record.confirmed : '0'
  }

  /**
   * List all deployed tokens.
   * @returns {Promise<Array>}
   */
  async listTokens () {
    const tokens = []
    const prefix = 'tick!'
    for await (const [key, value] of this._tokens.iterator({ gte: prefix, lt: prefix + '~' })) {
      tokens.push(value)
    }
    return tokens
  }

  /** Safe get — returns null instead of throwing for missing keys. */
  async _safeGet (sublevel, key) {
    try {
      const val = await sublevel.get(key)
      return val !== undefined ? val : null
    } catch { return null }
  }

  // ── Inscriptions ─────────────────────────────────────────

  /**
   * Store an inscription record with secondary indexes.
   * @param {{ txid: string, vout: number, contentType: string, contentSize: number, isBsv20: boolean, bsv20: object|null, timestamp: number, address: string|null }} record
   */
  async putInscription (record) {
    const key = `${record.txid}:${record.vout}`
    const suffix = `${record.txid}:${record.vout}`

    // Purge ALL stale secondary index entries pointing to this key
    try {
      const delBatch = []
      for await (const [idxKey, val] of this._inscriptionIdx.iterator()) {
        if (val === key && idxKey.endsWith(suffix)) delBatch.push({ type: 'del', key: idxKey })
      }
      if (delBatch.length) await this._inscriptionIdx.batch(delBatch)
    } catch {}

    // Route content through CAS
    if (record.content) {
      try {
        const cas = await this.putContent(record.content, record.contentType)
        record.contentHash = cas.contentHash
        record.contentLen = cas.contentLen
        // Strip raw content from inscription record if large (stored on filesystem)
        if (!cas.inline) {
          delete record.content
        }
      } catch {}
    }

    await this._inscriptions.put(key, record)

    const ts = String(record.timestamp).padStart(15, '0')
    const batch = [{ type: 'put', key: `time:${ts}:${suffix}`, value: key }]
    if (record.contentType) {
      batch.push({ type: 'put', key: `mime:${record.contentType}:${ts}:${suffix}`, value: key })
    }
    if (record.address) {
      batch.push({ type: 'put', key: `addr:${record.address}:${ts}:${suffix}`, value: key })
    }
    await this._inscriptionIdx.batch(batch)
  }

  /**
   * Query inscriptions with optional filters.
   * @param {{ mime?: string, address?: string, limit?: number }} opts
   * @returns {Promise<Array>}
   */
  async getInscriptions ({ mime, address, limit = 50 } = {}) {
    const results = []
    let prefix
    if (address) {
      prefix = `addr:${address}:`
    } else if (mime) {
      prefix = `mime:${mime}:`
    } else {
      prefix = 'time:'
    }

    for await (const [, primaryKey] of this._inscriptionIdx.iterator({
      gte: prefix, lt: prefix + '~', reverse: true, limit
    })) {
      try {
        const record = await this._inscriptions.get(primaryKey)
        if (record) {
          // Strip content from list results (can be 400KB+ per image)
          const { content, ...meta } = record
          results.push(meta)
        }
      } catch {}
    }
    return results
  }

  /**
   * Rebuild inscription secondary indexes from primary records.
   * Clears all index entries and re-creates from source of truth.
   * @returns {Promise<number>} count of inscriptions re-indexed
   */
  async rebuildInscriptionIndex () {
    // Clear entire index
    for await (const [key] of this._inscriptionIdx.iterator()) {
      await this._inscriptionIdx.del(key)
    }
    // Re-create from primary records
    let count = 0
    for await (const [, record] of this._inscriptions.iterator()) {
      const ts = String(record.timestamp).padStart(15, '0')
      const suffix = `${record.txid}:${record.vout}`
      const key = suffix
      const batch = [{ type: 'put', key: `time:${ts}:${suffix}`, value: key }]
      if (record.contentType) batch.push({ type: 'put', key: `mime:${record.contentType}:${ts}:${suffix}`, value: key })
      if (record.address) batch.push({ type: 'put', key: `addr:${record.address}:${ts}:${suffix}`, value: key })
      await this._inscriptionIdx.batch(batch)
      count++
    }
    return count
  }

  /**
   * Get a single inscription record (with content) by txid:vout.
   * @param {string} txid
   * @param {number} vout
   * @returns {Promise<object|null>}
   */
  async getInscription (txid, vout) {
    try {
      return await this._inscriptions.get(`${txid}:${vout}`)
    } catch {
      return null
    }
  }

  /**
   * Get total inscription count.
   * @returns {Promise<number>}
   */
  async getInscriptionCount () {
    let count = 0
    for await (const _ of this._inscriptions.keys()) count++
    return count
  }

  // ── x402 Payment Receipts ──────────────────────────────

  /**
   * Atomic claim — put-if-absent. Returns { ok: true } if claimed,
   * { ok: false } if txid already exists (replay blocked).
   *
   * abstract-level has NO `ifNotExists` put option — it is silently ignored, so a
   * naive put ALWAYS claims (every replay overwrites the prior claim and re-passes
   * the gate). Emulated atomically instead: LevelDB is single-process (it holds an
   * exclusive lock on its directory, so no second process can open this store), and
   * the in-process lock below makes the get→put critical section non-interleavable
   * for the same txid within the process. That is sufficient here — a cross-process
   * lock would be unreachable, because the backing store cannot be opened twice.
   */
  async claimTxid (txid, { routeKey, price, createdAt }) {
    const key = `u!${txid}`
    try {
      // _putIfAbsent holds the per-key in-process lock (FIFO), so concurrent claims of one txid serialize and only one wins.
      return { ok: await this._putIfAbsent(this._paymentReceipts, key, { status: 'claimed', routeKey, price, createdAt }) }
    } catch (err) {
      console.error(`[x402] unexpected claimTxid error for ${txid}:`, err.message)
      return { ok: false }
    }
  }

  /**
   * Put-if-absent, atomic inside this process. The `ifNotExists` put option this code used to rely
   * on is not implemented by the installed abstract-level (3.1.1): the option is ignored and a second
   * put simply overwrites, so a "claim" never failed. A per-key critical section around get-then-put
   * gives the guarantee instead; one process owns the database, so that is enough.
   * @returns {Promise<boolean>} true when this call wrote the key
   */
  async _putIfAbsent (sub, key, value) {
    return this._withLocks([key], async () => {
      const existing = await sub.get(key)
      if (existing !== undefined && existing !== null) return false
      await sub.put(key, value)
      return true
    })
  }

  /**
   * Run fn while holding the in-process critical section of every key (FIFO per key, keys taken in
   * sorted order so two multi-key callers cannot deadlock). Do not nest calls that share a key.
   */
  async _withLocks (keys, fn) {
    if (!this._claimLocks) this._claimLocks = new Map()
    const sorted = [...new Set(keys)].sort()
    const held = []
    try {
      for (const key of sorted) {
        const prev = this._claimLocks.get(key) || Promise.resolve()
        let release
        const mine = new Promise(resolve => { release = resolve })
        const tail = prev.then(() => mine)
        this._claimLocks.set(key, tail)
        held.push({ key, tail, release })
        await prev
      }
      return await fn()
    } finally {
      for (const h of held) {
        h.release()
        if (this._claimLocks.get(h.key) === h.tail) this._claimLocks.delete(h.key)
      }
    }
  }

  /**
   * One claim step for a BRC payment: the txid claim u!<txid> AND every input outpoint
   * i!<prevTxid>:<vout>, all put-if-absent in one critical section; either all are written or none.
   * A twin of an earlier payment (same coin, new txid) loses on the outpoint claim before any network call.
   * @param {Array<{prevTxid:string, prevVout:number}>} outpoints
   * @returns {Promise<{ ok: boolean, reason?: 'txid'|'outpoint' }>}
   */
  async claimPayment (txid, { routeKey, price, createdAt }, outpoints) {
    const ukey = `u!${txid}`
    const ikeys = outpoints.map(o => `i!${o.prevTxid}:${o.prevVout}`)
    try {
      return await this._withLocks([ukey, ...ikeys], async () => {
        const have = await this._paymentReceipts.get(ukey)
        if (have !== undefined && have !== null) return { ok: false, reason: 'txid' }
        for (const k of ikeys) {
          const e = await this._paymentReceipts.get(k)
          if (e !== undefined && e !== null && e.txid !== txid) return { ok: false, reason: 'outpoint' }
        }
        const ops = [{ type: 'put', key: ukey, value: { status: 'claimed', routeKey, price, createdAt } }]
        for (const k of ikeys) ops.push({ type: 'put', key: k, value: { txid, createdAt } })
        await this._paymentReceipts.batch(ops)
        return { ok: true }
      })
    } catch (err) {
      console.error(`[payments] unexpected claimPayment error for ${txid}:`, err.message)
      return { ok: false, reason: 'error' }
    }
  }

  /** Release a payment claim and the outpoint claims it owns (never a receipt). */
  async releasePayment (txid, outpoints) {
    const ukey = `u!${txid}`
    const ikeys = outpoints.map(o => `i!${o.prevTxid}:${o.prevVout}`)
    await this._withLocks([ukey, ...ikeys], async () => {
      const val = await this._paymentReceipts.get(ukey)
      if (!val || val.status !== 'claimed') return
      const ops = [{ type: 'del', key: ukey }]
      for (const k of ikeys) {
        const e = await this._paymentReceipts.get(k)
        if (e && e.txid === txid) ops.push({ type: 'del', key: k })
      }
      await this._paymentReceipts.batch(ops)
    })
  }

  /**
   * Release a claim (verification failed). Only deletes if status is 'claimed'.
   * Never deletes receipts — finalized payments are permanent.
   */
  async releaseClaim (txid) {
    const key = `u!${txid}`
    try {
      const val = await this._paymentReceipts.get(key)
      if (val && val.status === 'claimed') await this._paymentReceipts.del(key)
    } catch (err) {
      console.error(`[payments] could not release the claim for ${txid}:`, err && err.message)
    }
  }

  /**
   * Promote claim to permanent receipt. Overwrites in-place — key is
   * NEVER deleted after this, blocking replay permanently.
   */
  async finalizePayment (txid, receipt) {
    await this._paymentReceipts.put(`u!${txid}`, { ...receipt, status: 'receipt' })
  }

  /**
   * Read a payment record (claim or receipt). Returns null if absent. Lets the gate
   * inspect an existing receipt on a claim conflict (fulfillment-aware retry) without
   * touching the permanence invariant.
   */
  async getPaymentReceipt (txid) {
    try {
      return await this._paymentReceipts.get(`u!${txid}`) || null
    } catch (err) {
      // Absent key = legitimate null. A REAL DB error must be visible, not masked as "not found"
      // (callers still treat null as fail-safe "deny the retry" — but the failure is now logged).
      if (!(err && (err.code === 'LEVEL_NOT_FOUND' || err.notFound))) {
        console.error(`[x402] getPaymentReceipt DB error for ${txid}:`, err && err.message)
      }
      return null
    }
  }

  /**
   * Mark a fulfillment-aware receipt as fulfilled (the service delivered a truthful
   * answer). Flips the flag IN PLACE — the key is never deleted, so replay protection
   * is untouched. Idempotent; no-op for claims / missing keys. Callers AWAIT this so a
   * credit can't silently stay open after we answer. Never throws — returns false + logs
   * LOUDLY on failure (an unconsumed credit = free re-serves of this answer until the
   * store recovers; that must be visible, not swallowed).
   */
  async markFulfilled (txid) {
    const key = `u!${txid}`
    try {
      const val = await this._paymentReceipts.get(key)
      if (val && val.status === 'receipt' && val.fulfilled === false) {
        await this._paymentReceipts.put(key, { ...val, fulfilled: true, fulfilledAt: Date.now() })
      }
      return true
    } catch (err) {
      console.error(`[x402][ALERT] markFulfilled FAILED for ${txid} — credit remains redeemable:`, err.message)
      return false
    }
  }

  /**
   * Startup sweep — delete stale claims older than maxAgeMs (default 5 min).
   * Only touches status === 'claimed' keys. Receipts are untouched.
   */
  async cleanupStaleClaims (maxAgeMs = 300000, { graceMs = 3600000, prefixMaxAgeMs = 30 * 86400000 } = {}) {
    const now = Date.now()
    // Candidates come from an iterator snapshot. Each is deleted under its own per-key lock after a
    // re-read that still shows the condition: a claim that became a receipt (or a key that another
    // payment took over) in the meantime is never deleted.
    const dropIf = async (key, still) => {
      await this._withLocks([key], async () => {
        let cur
        try { cur = await this._paymentReceipts.get(key) } catch { return }
        if (cur === undefined || cur === null) return
        if (await still(cur)) await this._paymentReceipts.del(key)
      })
    }
    const stale = []
    for await (const [key, val] of this._paymentReceipts.iterator({ gte: 'u!', lt: 'u~' })) {
      if (val.status !== 'claimed') continue
      if (!val.createdAt || (now - val.createdAt) > maxAgeMs) stale.push([key, val.createdAt])
    }
    for (const [key, created] of stale) {
      await dropIf(key, (cur) => cur.status === 'claimed' && cur.createdAt === created && (!cur.createdAt || (now - cur.createdAt) > maxAgeMs))
    }
    // Outpoint claims whose payment never became a receipt go with the stale claim.
    const dropI = []
    for await (const [key, val] of this._paymentReceipts.iterator({ gte: 'i!', lt: 'i~' })) {
      const u = await this._paymentReceipts.get(`u!${val.txid}`)
      if (u && u.status === 'receipt') continue
      if (u && u.status === 'claimed' && val.createdAt && (now - val.createdAt) <= maxAgeMs) continue
      dropI.push([key, val.txid, val.createdAt])
    }
    for (const [key, txid, created] of dropI) {
      await dropIf(key, async (cur) => {
        if (cur.txid !== txid || cur.createdAt !== created) return false // taken over by another payment
        const u = await this._paymentReceipts.get(`u!${txid}`)
        if (u && u.status === 'receipt') return false
        if (u && u.status === 'claimed' && cur.createdAt && (now - cur.createdAt) <= maxAgeMs) return false
        return true
      })
    }
    // Markers: grace markers past the grace window; burnt BRC-105 prefixes past prefixMaxAgeMs.
    const dropA = []
    for await (const [key, val] of this._paymentReceipts.iterator({ gte: 'a!', lt: 'a~' })) {
      if (!val || !Number.isFinite(val.paidAt) || now - val.paidAt > graceMs) dropA.push(key)
    }
    for (const key of dropA) await dropIf(key, (cur) => !cur || !Number.isFinite(cur.paidAt) || now - cur.paidAt > graceMs)
    const dropN = []
    for await (const [key, val] of this._paymentReceipts.iterator({ gte: 'n!', lt: 'n~' })) {
      if (!val || !Number.isFinite(val.usedAt) || now - val.usedAt > prefixMaxAgeMs) dropN.push(key)
    }
    for (const key of dropN) await dropIf(key, (cur) => !cur || !Number.isFinite(cur.usedAt) || now - cur.usedAt > prefixMaxAgeMs)
  }

  /**
   * Prune old receipts — chunked batch deletes for receipts older than N months.
   */
  async pruneOldReceipts (monthsToKeep = 6) {
    const cutoffMs = Date.now() - (monthsToKeep * 30 * 24 * 60 * 60 * 1000)
    const CHUNK = 500
    let ops = []
    for await (const [key, val] of this._paymentReceipts.iterator({ gte: 'u!', lt: 'u~' })) {
      if (val.status !== 'receipt') continue
      if (val.createdAt && val.createdAt < cutoffMs) {
        ops.push({ type: 'del', key })
        if (ops.length >= CHUNK) { await this._paymentReceipts.batch(ops); ops = [] }
      }
    }
    if (ops.length > 0) await this._paymentReceipts.batch(ops)
  }

  // ── BRC-121 / BRC-105 payments (same sublevel, other key prefixes) ──
  //
  //   u!<txid>              claim, then permanent receipt (shared by x402, BRC-121 and BRC-105)
  //   p!<txid>:<vout>       receive record: how to compute the key that spends the output
  //   n!<prefix>            BRC-105 derivation prefix, used once
  //   a!<routeKey>!<txid>   a payment was taken for this user txid on this route (grace window)
  //
  //   i!<prevTxid>:<vout>   input outpoint claimed by a payment (one coin buys once, whatever the txid)
  //
  // cleanupStaleClaims (at start, then hourly) drops stale u!/i! claims, a! past the grace window and n! past 30 days.
  // p! records are never pruned.

  /** Write a receive record. The derivation strings in it are the only way to spend the output. */
  async putReceiveRecord (rec) {
    if (!rec || !/^[0-9a-f]{64}$/.test(rec.txid) || !Number.isInteger(rec.vout)) throw new Error('bad receive record')
    const key = `p!${rec.txid}:${rec.vout}`
    return this._withLocks([key], async () => {
      const cur = await this.getReceiveRecord(rec.txid, rec.vout)
      // A sweep, a swept coin or a dead mark is never overwritten by a resubmission.
      if (cur && ['sweeping', 'swept', 'dead'].includes(cur.state)) return { ok: false, state: cur.state }
      await this._paymentReceipts.put(key, cur ? { ...cur, ...rec } : rec)
      return { ok: true }
    })
  }

  /** True when u!<txid> already holds a finalized receipt. */
  async hasReceipt (txid) {
    try { const v = await this._paymentReceipts.get(`u!${txid}`); return !!v && v.status === 'receipt' } catch { return false }
  }

  async getReceiveRecord (txid, vout) {
    try { return (await this._paymentReceipts.get(`p!${txid}:${vout}`)) ?? null } catch { return null }
  }

  /**
   * @param {{ states?: string[], limit?: number }} [opts]
   * @returns {Promise<object[]>} oldest key first
   */
  async getReceiveRecords ({ states = null, limit = Infinity } = {}) {
    const out = []
    for await (const [, val] of this._paymentReceipts.iterator({ gte: 'p!', lt: 'p~' })) {
      if (states && !states.includes(val.state)) continue
      out.push(val)
      if (out.length >= limit) break
    }
    return out
  }

  /**
   * Merge fields into an existing receive record. Read, merge and write happen under the record's
   * lock, so a late patch (an outcome) can never write back a stale copy over a newer state.
   * Returns false when there is none.
   */
  async updateReceiveRecord (txid, vout, patch) {
    const key = `p!${txid}:${vout}`
    return this._withLocks([key], async () => {
      const rec = await this.getReceiveRecord(txid, vout)
      if (!rec) return false
      await this._paymentReceipts.put(key, { ...rec, ...patch })
      return true
    })
  }

  /**
   * One atomic write: the claim becomes a permanent receipt, the receive record becomes
   * 'accepted', and (when given) the paid-attempt marker is written. A crash leaves all or none.
   * attempt.txids: the transaction ids of the paid submission (grace applies only to a subset of them).
   */
  async finalizeBrcPayment ({ txid, vout, receipt, recordPatch, attempt }) {
    const key = `p!${txid}:${vout}`
    await this._withLocks([key], async () => {
      const rec = await this.getReceiveRecord(txid, vout)
      if (!rec) throw new Error('no receive record to finalize')
      const ops = [
        { type: 'put', key: `u!${txid}`, value: { ...receipt, status: 'receipt' } },
        { type: 'put', key, value: { ...rec, ...recordPatch } }
      ]
      if (attempt) ops.push({ type: 'put', key: `a!${attempt.routeKey}!${attempt.txid}`, value: { paidAt: attempt.paidAt, paymentTxid: txid, scheme: attempt.scheme, txids: attempt.txids || [attempt.txid] } })
      await this._paymentReceipts.batch(ops)
    })
  }

  /** Mark receive records swept in one atomic batch. @param {Array<{txid:string,vout:number}>} outs */
  async markSwept (outs, sweptTxid) {
    await this._patchMany(outs, () => ({ state: 'swept', sweptTxid, sweptAt: Date.now() }))
  }

  /** Merge the same fields into several receive records in one atomic batch. @param {Array<{txid:string,vout:number}>} outs */
  async markReceiveState (outs, patch) {
    await this._patchMany(outs, () => patch)
  }

  async _patchMany (outs, patchFor) {
    await this._withLocks(outs.map(o => `p!${o.txid}:${o.vout}`), async () => {
      const ops = []
      for (const o of outs) {
        const rec = await this.getReceiveRecord(o.txid, o.vout)
        if (!rec) continue
        ops.push({ type: 'put', key: `p!${o.txid}:${o.vout}`, value: { ...rec, ...patchFor(rec) } })
      }
      if (ops.length) await this._paymentReceipts.batch(ops)
    })
  }

  /** Atomic put-if-absent of a BRC-105 derivation prefix. { ok: false } if it was used before. */
  async claimPrefix (prefix, meta = {}) {
    const ok = await this._putIfAbsent(this._paymentReceipts, `n!${prefix}`, { usedAt: Date.now(), ...meta })
    return { ok }
  }

  /** The claim record of a burnt prefix ({ usedAt, identityKey, txid? }), or null. */
  async getPrefixClaim (prefix) {
    try { return (await this._paymentReceipts.get(`n!${prefix}`)) ?? null } catch { return null }
  }

  /** A payment was taken for this user txid on this route. meta.txids: the paid submission's transaction ids. */
  async putPaidAttempt (routeKey, txid, meta = {}) {
    await this._paymentReceipts.put(`a!${routeKey}!${txid}`, { paidAt: Date.now(), ...meta })
  }

  /**
   * True when a payment for this user txid on this route is younger than graceMs AND every txid of
   * the retried submission was part of the paid one (a marker without a list covers only the txid itself).
   * @param {string[]} [txids]  the retried submission's txids (default: just txid)
   */
  async hasPaidAttempt (routeKey, txid, graceMs, now = Date.now(), txids = null) {
    try {
      const v = await this._paymentReceipts.get(`a!${routeKey}!${txid}`)
      if (!(v && Number.isFinite(v.paidAt) && now - v.paidAt <= graceMs)) return false
      const paid = new Set(Array.isArray(v.txids) && v.txids.length ? v.txids : [txid])
      return (txids && txids.length ? txids : [txid]).every(t => paid.has(t))
    } catch { return false }
  }

  /** Coins received on derived keys and not yet swept. */
  async getUnsweptTotals () {
    let sats = 0
    let count = 0
    for await (const [, val] of this._paymentReceipts.iterator({ gte: 'p!', lt: 'p~' })) {
      if (val.state !== 'accepted') continue
      sats += Number(val.satoshis) || 0
      count++
    }
    return { sats, count }
  }
}

/** Double SHA-256 (Bitcoin standard) */
function doubleSha256 (data) {
  return createHash('sha256').update(
    createHash('sha256').update(data).digest()
  ).digest()
}
