import { EventEmitter } from 'node:events'

/**
 * Mempool storage: txid -> raw transaction.
 *
 * Bodies are kept as Buffers, not hex strings: half the size, and outside the V8 heap, so a burst of large
 * transactions cannot push the heap into garbage-collection thrash. `bytes` tracks the total so the relay can
 * bound the store by size as well as by count (a count cap alone is no bound: one transaction may be 100 MB).
 * get() still returns hex, so every reader keeps working unchanged. Only valid even-length hex is accepted.
 */
export class MempoolStore extends Map {
  constructor () { super(); this.bytes = 0 }

  set (txid, rawHex) {
    const buf = Buffer.from(rawHex, 'hex')
    if (buf.length * 2 !== rawHex.length) throw new Error(`mempool: ${txid} is not valid hex`)
    const old = super.get(txid)
    if (old) this.bytes -= old.length
    super.set(txid, buf)
    this.bytes += buf.length
    return this
  }

  get (txid) {
    const buf = super.get(txid)
    return buf ? buf.toString('hex') : undefined
  }

  delete (txid) {
    const buf = super.get(txid)
    if (buf) this.bytes -= buf.length
    return super.delete(txid)
  }

  clear () {
    this.bytes = 0
    super.clear()
  }

  // Iteration yields hex too, like get(): readers such as GET /mempool and /api/address/:addr/mempool
  // destructure [txid, rawHex] and use rawHex.length / 2 as the size.
  * entries () { for (const [txid, buf] of super.entries()) yield [txid, buf.toString('hex')] }
  * values () { for (const buf of super.values()) yield buf.toString('hex') }
  [Symbol.iterator] () { return this.entries() }
  forEach (fn, thisArg) { for (const [txid, hex] of this.entries()) fn.call(thisArg, hex, txid, this) }

  /** The raw body as a Buffer (no hex copy), or undefined. */
  getRaw (txid) { return super.get(txid) }
}

/**
 * TxRelay — relays transactions between peers.
 *
 * Uses the INV/GETDATA pattern (like Bitcoin P2P):
 * 1. Peer announces a txid via tx_announce
 * 2. If we haven't seen it, we request the full tx via tx_request
 * 3. Peer responds with the raw tx hex via tx message
 * 4. We store it and re-announce to other peers
 *
 * Message types:
 *   tx_announce   — { type, txid }
 *   tx_request    — { type, txid }
 *   tx            — { type, txid, rawHex }
 *   tx_confirmed  — { type, txid, source, bsvPeers, bridge, ts }
 *
 * Events:
 *   'tx:new'       — { txid, rawHex } — new transaction received or submitted
 *   'tx:confirmed' — { txid, source, bsvPeers, bridge, ts } — remote bridge confirmed broadcast
 */
export class TxRelay extends EventEmitter {
  /**
   * @param {import('./peer-manager.js').PeerManager} peerManager
   * @param {object} [opts]
   * @param {number} [opts.maxMempool=1000] — Max txs in local mempool
   * @param {number} [opts.maxMempoolBytes=268435456] — Max total raw bytes in the local mempool (256 MiB)
   */
  constructor (peerManager, opts = {}) {
    super()
    this.peerManager = peerManager
    this.bridgeName = opts.bridgeName || 'unknown'
    /** @type {MempoolStore} txid → raw tx (get() returns hex) */
    this.mempool = new MempoolStore()
    /** @type {Set<string>} txids we've already seen (dedup) */
    this.seen = new Set()
    this._maxMempool = opts.maxMempool || 1000
    this._maxMempoolBytes = opts.maxMempoolBytes || 256 * 1024 * 1024
    this._seenMax = opts.maxSeen || 50000

    /** @type {Map<string, number>} txid → timestamp first seen via BSV P2P inv */
    this.knownTxids = new Map()
    this._knownTxidMax = opts.maxKnownTxids || 10000
    this._knownTxidTtlMs = opts.knownTxidTtlMs || 600000 // 10 min

    // g-345 origin-tag / selective fetch. Mesh tx announces carry an origin:
    //   'broadcast'  — a real federation write (explicit broadcastTx callers)
    //   'p2p-relay'  — global-mempool chatter observed from BSV P2P
    //   (absent)     — an older mesh member that doesn't tag ('untagged')
    // With selectiveFetch ON (indexer-backed bridges), only 'broadcast'-tagged
    // announces get their bodies requested; chatter/untagged announces are
    // tracked as seen but never downloaded — so one self-sufficient mesh member
    // can't re-import the whole mempool firehose into indexer-backed boxes.
    // Self-sufficient bridges (default) fetch everything, as always.
    this._selectiveFetch = opts.selectiveFetch ?? false
    /** @type {Map<string, string>} txid → origin (for faithful re-announce) */
    this.txOrigins = new Map()
    this._txOriginMax = opts.maxTxOrigins || 50000
    /** @type {Set<string>} txids we've already sent a tx_request for (pack attack 2:
     *  the fetch-decision is split from seen-dedup so a later 'broadcast' announce
     *  can rescue a txid first seen as chatter; this set bounds re-requests). */
    this._requestedTxids = new Set()
    this._requestedMax = opts.maxRequested || 50000
    /** @type {Set<string>} txids held for local listeners only (P2P-origin while relayToMesh is off).
     *  They are not in `seen`, and the mesh message handlers treat them as unknown, so a mesh peer
     *  cannot tell them from a tx this bridge never saw. */
    this.localOnly = new Set()
    this._localOnlyMax = opts.maxLocalOnly || 50000

    /** @type {Map<string, Array>} txid → array of confirmation reports from other bridges */
    this.confirmations = new Map()
    this._confirmMax = 5000
    this._confirmTtlMs = 120000 // 2 min — short-lived, just for the broadcast response window

    this.peerManager.on('peer:message', ({ pubkeyHex, message }) => {
      this._handleMessage(pubkeyHex, message)
    })
  }

  /**
   * Submit a new tx for relay to all peers.
   * @param {string} txid
   * @param {string} rawHex
   * @param {string} [origin]
   * @param {{ announce?: boolean }} [opts] announce: false keeps the tx local (no tx_announce to mesh peers)
   * @returns {number} Number of peers the announce was sent to
   */
  broadcastTx (txid, rawHex, origin = 'broadcast', { announce = true } = {}) {
    if (this.seen.has(txid)) return 0
    if (!announce) {
      // Local only: not in `seen`, flagged so no mesh handler answers for it (R2-M1)
      if (this.localOnly.has(txid)) return 0
      if (this.localOnly.size >= this._localOnlyMax) this.localOnly.delete(this.localOnly.values().next().value)
      this.localOnly.add(txid)
      this._storeTx(txid, rawHex)
      this.emit('tx:new', { txid, rawHex })
      return 0
    }
    this._trackSeen(txid)
    this._storeTx(txid, rawHex)
    this._trackOrigin(txid, origin)
    this.emit('tx:new', { txid, rawHex })
    return this.peerManager.broadcast({ type: 'tx_announce', txid, origin })
  }

  /**
   * Toggle selective fetch (g-345). Set true on indexer-backed bridges so only
   * 'broadcast'-origin announces are downloaded. Settable after construction
   * because the operating mode is resolved later in startup than TxRelay.
   * @param {boolean} v
   */
  setSelectiveFetch (v) {
    this._selectiveFetch = !!v
  }

  /**
   * Get a tx from the local mempool.
   * @param {string} txid
   * @returns {string|null} rawHex or null
   */
  getTx (txid) {
    return this.mempool.get(txid) || null
  }

  /**
   * Record a txid as "seen on the BSV network" without storing the full tx.
   * @param {string} txid
   */
  trackTxid (txid) {
    if (this.knownTxids.has(txid)) return
    // LRU eviction: when at capacity, delete oldest entry
    if (this.knownTxids.size >= this._knownTxidMax) {
      const oldest = this.knownTxids.keys().next().value
      this.knownTxids.delete(oldest)
    }
    this.knownTxids.set(txid, Date.now())
  }

  /**
   * Check if we've seen a txid on the network (inv or mempool).
   * @param {string} txid
   * @returns {boolean}
   */
  hasSeen (txid) {
    return this.seen.has(txid) || this.knownTxids.has(txid)
  }

  /**
   * Report that THIS bridge confirmed a tx to BSV miners.
   * Gossips the confirmation to all mesh peers so the originator can collect the aggregate.
   * @param {string} txid
   * @param {string} source — 'p2p', 'arc', or 'woc'
   * @param {number} bsvPeers — number of BSV P2P peers that accepted
   */
  confirmTx (txid, source, bsvPeers = 0) {
    const report = { txid, source, bsvPeers, bridge: this.bridgeName, ts: Date.now() }
    this._storeConfirmation(txid, report)
    this.peerManager.broadcast({ type: 'tx_confirmed', ...report })
  }

  /**
   * Get all confirmation reports for a txid (local + remote).
   * @param {string} txid
   * @returns {{ bridges: number, totalBsvPeers: number, confirmations: Array }}
   */
  getConfirmations (txid) {
    const reports = this.confirmations.get(txid) || []
    let totalBsvPeers = 0
    for (const r of reports) totalBsvPeers += r.bsvPeers || 0
    return {
      bridges: reports.length,
      totalBsvPeers,
      confirmations: reports
    }
  }

  /** @private — remember a txid's announce origin with LRU eviction (g-345) */
  _trackOrigin (txid, origin) {
    if (!origin) return
    if (this.txOrigins.size >= this._txOriginMax) {
      this.txOrigins.delete(this.txOrigins.keys().next().value)
    }
    this.txOrigins.set(txid, origin)
  }

  /** @private — add txid to seen set with LRU eviction */
  _trackSeen (txid) {
    if (this.seen.has(txid)) return
    if (this.seen.size >= this._seenMax) {
      this.seen.delete(this.seen.values().next().value)
    }
    this.seen.add(txid)
  }

  /** @private */
  _storeTx (txid, rawHex) {
    const size = typeof rawHex === 'string' ? rawHex.length / 2 : 0
    if (!size || size > this._maxMempoolBytes) {
      // Larger than the whole byte budget (or empty): relayed by announce, but its body is not held here.
      console.warn(`[tx-relay] not holding ${txid}: ${size} bytes against a mempool budget of ${this._maxMempoolBytes}`)
      this.emit('tx:not-held', { txid, size })
      return false
    }
    while (this.mempool.size > 0 &&
           (this.mempool.size >= this._maxMempool || this.mempool.bytes + size > this._maxMempoolBytes)) {
      this._evictOne()
    }
    try {
      this.mempool.set(txid, rawHex)
    } catch (err) {
      console.warn(`[tx-relay] not holding ${txid}: ${err.message}`)
      this.emit('tx:not-held', { txid, size })
      return false
    }
    return true
  }

  /**
   * @private — evict one body, oldest first, but pass over federation writes (origin 'broadcast') among the
   * oldest 64 so global-mempool chatter cannot push a bridge's own broadcast out before mesh peers fetch it.
   * The scan is bounded; if those 64 are all broadcasts, the oldest goes anyway.
   */
  _evictOne () {
    let victim
    let looked = 0
    for (const txid of this.mempool.keys()) {
      if (this.txOrigins.get(txid) !== 'broadcast') { victim = txid; break }
      if (++looked >= 64) break
    }
    if (victim === undefined) victim = this.mempool.keys().next().value
    this.mempool.delete(victim)
  }

  /** @private — store a confirmation report with LRU eviction */
  _storeConfirmation (txid, report) {
    if (!this.confirmations.has(txid)) {
      if (this.confirmations.size >= this._confirmMax) {
        const oldest = this.confirmations.keys().next().value
        this.confirmations.delete(oldest)
      }
      this.confirmations.set(txid, [])
    }
    const arr = this.confirmations.get(txid)
    // Dedup by bridge name
    if (!arr.some(r => r.bridge === report.bridge)) {
      arr.push(report)
    }
  }

  /** @private */
  _handleMessage (pubkeyHex, message) {
    switch (message.type) {
      case 'tx_announce':
        this._onTxAnnounce(pubkeyHex, message)
        break
      case 'tx_request':
        this._onTxRequest(pubkeyHex, message)
        break
      case 'tx':
        this._onTx(pubkeyHex, message)
        break
      case 'tx_confirmed':
        this._onTxConfirmed(pubkeyHex, message)
        break
    }
  }

  /** @private */
  _onTxAnnounce (pubkeyHex, msg) {
    const origin = msg.origin || 'untagged'
    this._trackOrigin(msg.txid, origin)
    const alreadySeen = this.seen.has(msg.txid)
    if (!alreadySeen) this._trackSeen(msg.txid)
    // A local-only tx is treated exactly as unseen (R2-M1)
    if (this.mempool.has(msg.txid) && !this.localOnly.has(msg.txid)) return // already hold the body
    if (this._selectiveFetch) {
      // g-345 selective fetch: only download the bodies of real federation
      // writes. Chatter ('p2p-relay') and announces from older non-tagging
      // members ('untagged') are tracked, never fetched. The fetch decision is
      // deliberately split from seen-dedup (pack attack 2): a 'broadcast'
      // announce for a txid first seen as chatter still gets fetched —
      // _requestedTxids bounds this to one tx_request per txid.
      if (origin !== 'broadcast') return
      if (this._requestedTxids.has(msg.txid)) return
    } else if (alreadySeen) {
      return // classic dedup — self-sufficient behavior unchanged
    }
    this._trackRequested(msg.txid)
    const conn = this.peerManager.peers.get(pubkeyHex)
    if (conn) {
      conn.send({ type: 'tx_request', txid: msg.txid })
    }
  }

  /** @private — remember that we've requested this txid (LRU-capped) */
  _trackRequested (txid) {
    if (this._requestedTxids.size >= this._requestedMax) {
      this._requestedTxids.delete(this._requestedTxids.values().next().value)
    }
    this._requestedTxids.add(txid)
  }

  /** @private */
  _onTxRequest (pubkeyHex, msg) {
    if (this.localOnly.has(msg.txid)) return // refused like an unknown tx (R2-M1)
    const rawHex = this.mempool.get(msg.txid)
    if (rawHex) {
      const conn = this.peerManager.peers.get(pubkeyHex)
      if (conn) {
        // Include the origin so the requester can re-announce it faithfully
        conn.send({ type: 'tx', txid: msg.txid, rawHex, origin: this.txOrigins.get(msg.txid) })
      }
    }
  }

  /** @private */
  _onTx (pubkeyHex, msg) {
    if (!msg.txid || !msg.rawHex) return
    if (this.mempool.has(msg.txid) && !this.localOnly.has(msg.txid)) return
    this.localOnly.delete(msg.txid) // a peer handed it to us: it is mesh-known now, as for any unseen tx
    this._storeTx(msg.txid, msg.rawHex)
    const origin = msg.origin || this.txOrigins.get(msg.txid)
    this._trackOrigin(msg.txid, origin)
    this.emit('tx:new', { txid: msg.txid, rawHex: msg.rawHex })
    // Re-announce to all peers except the source — preserving the origin tag
    // (never upgrade chatter to 'broadcast'; absent stays absent)
    const announce = { type: 'tx_announce', txid: msg.txid }
    if (origin && origin !== 'untagged') announce.origin = origin
    this.peerManager.broadcast(announce, pubkeyHex)
  }

  /** @private — remote bridge confirmed a tx broadcast */
  _onTxConfirmed (pubkeyHex, msg) {
    if (!msg.txid) return
    const report = {
      txid: msg.txid,
      source: msg.source || 'unknown',
      bsvPeers: msg.bsvPeers || 0,
      bridge: msg.bridge || pubkeyHex.slice(0, 16),
      ts: msg.ts || Date.now()
    }
    this._storeConfirmation(msg.txid, report)
    this.emit('tx:confirmed', report)
  }
}
