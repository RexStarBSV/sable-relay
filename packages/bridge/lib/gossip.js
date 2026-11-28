import { EventEmitter } from 'node:events'
import { signHash, verifyHash } from '@relay-federation/common/crypto'
import { sanitizeAlternates, MAX_ENDPOINTS } from './endpoint-util.js'
import { KeyedTokenBucket, allowPerKey } from './rate-limit.js'

// Domain tag for endpointsSig, so a signature made for any other purpose never verifies as an endpoints list.
export const ENDPOINTS_DOMAIN = 'relay-federation/endpoints/v2'

/**
 * GossipManager — peer discovery via WebSocket gossip protocol.
 *
 * Replaces HTTP-based registry scanning with pure P2P peer discovery.
 * Three message types:
 *
 *   getpeers   — "tell me who you know"
 *   peers      — response with list of known peers
 *   announce   — "I'm alive" (signed, propagated to all peers)
 *
 * Announcements are signed with the bridge's private key to prevent
 * impersonation. Each announcement includes a timestamp — stale
 * announcements (older than maxAge) are discarded.
 *
 * Events:
 *   'peer:discovered'  — { pubkeyHex, endpoint, meshId }
 *   'peers:response'   — { peers: Array }
 */
export class GossipManager extends EventEmitter {
  /**
   * @param {import('./peer-manager.js').PeerManager} peerManager
   * @param {object} opts
   * @param {import('@bsv/sdk').PrivateKey} opts.privKey — Bridge private key for signing
   * @param {string} opts.pubkeyHex — Our compressed pubkey hex
   * @param {string} opts.endpoint — Our advertised WSS endpoint
   * @param {string} [opts.meshId='70016'] — Mesh identifier
   * @param {number} [opts.announceIntervalMs=60000] — Re-announce interval
   * @param {number} [opts.maxAge=300000] — Max age for announcements (5 min)
   * @param {number} [opts.maxPeersResponse=50] — Max peers in a response
   */
  constructor (peerManager, opts) {
    super()
    this.peerManager = peerManager
    this._privKey = opts.privKey
    this._pubkeyHex = opts.pubkeyHex
    this._endpoint = opts.endpoint
    this._endpoints = sanitizeAlternates(opts.endpoints, opts.endpoint) // further endpoints, announced with endpointsSig
    this._announce = opts.announce !== false // leaf mode: never announce our own endpoint
    this._meshId = opts.meshId || '70016'
    this._announceIntervalMs = opts.announceIntervalMs || 60000
    this._maxAge = opts.maxAge || 300000
    this._maxPeersResponse = opts.maxPeersResponse || 50
    // Reachability (from OUR probes, over our own route) is tracked apart from announcement freshness: a bridge that is
    // re-announced second-hand but that we can never reach is left out of OUR active set and not relayed. Local only.
    this._failThreshold = Number.isInteger(opts.directoryFailThreshold) && opts.directoryFailThreshold >= 1 ? opts.directoryFailThreshold : 6
    this._unreachableMaxAgeMs = Number.isFinite(opts.directoryUnreachableMaxAgeMs) && opts.directoryUnreachableMaxAgeMs > 0 ? opts.directoryUnreachableMaxAgeMs : 21600000
    /** @type {Map<string, { lastReachable: number, failCount: number }>} kept beside the entries so a re-announce never resets it */
    this._reach = new Map()
    /** @type {Set<string>} operator-configured seeds: never left out */
    this._seedKeys = new Set()

    // ── flood / amplification hardening ──
    this._maxInboundPeers = opts.maxInboundPeers || 100              // cap inbound 'peers' list length
    this._maxDirectory = opts.maxDirectory || 1000                  // LRU cap on directory size
    this._peersIntervalMs = opts.peersIntervalMs || 1000            // per-sender 'peers' min interval
    this._announceOriginIntervalMs = opts.announceOriginIntervalMs || 20000 // per-originator announce min interval
    this._endpointOk = typeof opts.endpointFilter === 'function' ? opts.endpointFilter : () => true
    /** @type {Map<string, number>} per-sender last 'peers' ts */
    this._lastPeersFrom = new Map()
    /** @type {Map<string, number>} per-originator last accepted announce ts */
    this._lastAnnounceFrom = new Map()
    /** per-source-connection announce CPU guard (bounds verify ops under flood) */
    this._announceBuckets = new KeyedTokenBucket({ capacity: 60, refillPerSec: 10 })

    /** @type {Map<string, { pubkeyHex: string, endpoint: string, meshId: string, lastSeen: number }>} */
    this._directory = new Map()
    /** @type {Map<string, Set<string>>} pubkey -> endpoints vouched by a signed announce, the registry or config seeds.
     *  A handshake hello names an endpoint but does not prove it, so it cannot replace these (S6). */
    this._pinned = new Map()

    /** @type {Set<string>} recently seen announce hashes (dedup) */
    this._seenAnnounces = new Set()

    this._announceTimer = null

    /** @type {number|null} timestamp of our most recent outbound announce (broadcast health) */
    this._lastAnnounceAt = null
    /** @type {number} peers our last announce was broadcast to */
    this._lastAnnounceReach = 0

    this.peerManager.on('peer:message', ({ pubkeyHex, message }) => {
      this._handleMessage(pubkeyHex, message)
    })
  }

  /**
   * Start periodic announcements.
   */
  start () {
    if (!this._announce) return
    // Announce immediately
    this._broadcastAnnounce()
    // Then on interval
    this._announceTimer = setInterval(() => {
      this._broadcastAnnounce()
    }, this._announceIntervalMs)
    if (this._announceTimer.unref) this._announceTimer.unref()
  }

  /**
   * Stop periodic announcements.
   */
  stop () {
    if (this._announceTimer) {
      clearInterval(this._announceTimer)
      this._announceTimer = null
    }
  }

  /**
   * Request peer list from a specific peer.
   * @param {string} pubkeyHex — peer to ask
   */
  requestPeers (pubkeyHex) {
    const conn = this.peerManager.peers.get(pubkeyHex)
    if (conn) {
      conn.send({ type: 'getpeers' })
    }
  }

  /**
   * Request peer lists from all connected peers.
   */
  requestPeersFromAll () {
    this.peerManager.broadcast({ type: 'getpeers' })
  }

  /**
   * Record the result of one reachability probe of a known bridge. No-op for a key that is not in the directory.
   * @param {string} pubkeyHex
   * @param {boolean} ok
   */
  noteReachability (pubkeyHex, ok) {
    if (!this._directory.has(pubkeyHex)) return
    const r = this._reach.get(pubkeyHex) || { lastReachable: 0, failCount: 0 }
    if (ok) { r.lastReachable = Date.now(); r.failCount = 0 } else r.failCount++
    this._reach.set(pubkeyHex, r)
  }

  /** Whether we have long been unable to reach this bridge (see getDirectory). Never true for self or a configured seed. */
  isLongUnreachable (pubkeyHex) { return this._isLongUnreachable(pubkeyHex) }

  /** @private true when we have long been unable to reach this bridge (never true for self, a seed, or a bridge with no recent failure) */
  _isLongUnreachable (pubkeyHex, now = Date.now()) {
    if (pubkeyHex === this._pubkeyHex || this._seedKeys.has(pubkeyHex)) return false
    const r = this._reach.get(pubkeyHex)
    if (!r || r.failCount === 0) return false
    if (!r.lastReachable) return r.failCount >= this._failThreshold
    return now - r.lastReachable > this._unreachableMaxAgeMs
  }

  /**
   * Get the current peer directory: announcements still fresh, minus bridges we have long been unable to reach.
   * Left-out entries stay stored and return after one successful probe.
   * @param {{ includeUnreachable?: boolean }} [o] includeUnreachable: also return the left-out ones (the prober needs them to find out they came back)
   * @returns {Array<{ pubkeyHex: string, endpoint: string, meshId: string, lastSeen: number }>}
   */
  getDirectory (o = {}) {
    const now = Date.now()
    const result = []
    for (const [, entry] of this._directory) {
      if (now - entry.lastSeen < this._maxAge && (o.includeUnreachable || !this._isLongUnreachable(entry.pubkeyHex, now))) {
        result.push({ ...entry })
      }
    }
    return result
  }

  /**
   * Get directory size (excluding stale entries).
   * @returns {number}
   */
  directorySize () {
    return this.getDirectory().length
  }

  /**
   * Manually add a peer to the directory (e.g., seed peers from config).
   * @param {{ pubkeyHex: string, endpoint: string, meshId?: string }} peer
   */
  addSeed (peer) {
    this._seedKeys.add(peer.pubkeyHex)
    this._pin(peer.pubkeyHex, [peer.endpoint, ...(this._altsOf(peer) || [])])
    this._directory.set(peer.pubkeyHex, {
      pubkeyHex: peer.pubkeyHex,
      endpoint: peer.endpoint,
      ...(this._altsOf(peer) ? { endpoints: this._altsOf(peer) } : {}),
      meshId: peer.meshId || this._meshId,
      lastSeen: Date.now()
    })
  }

  /** @private */
  _pin (pubkeyHex, endpoints) {
    if (!this._pinned.has(pubkeyHex) && this._pinned.size >= this._maxDirectory * 2) {
      this._pinned.delete(this._pinned.keys().next().value)
    }
    this._pinned.set(pubkeyHex, new Set(endpoints.filter(Boolean)))
  }

  /** @private further endpoints of a peer object, filtered like any directory endpoint, or null */
  _altsOf (peer) {
    const list = sanitizeAlternates(peer.endpoints, peer.endpoint).filter(e => this._endpointOk(e))
    return list.length ? list : null
  }

  /**
   * Update a peer's endpoint after successful handshake and broadcast the update.
   *
   * This enables self-healing when a peer changes IP: after they complete a
   * cryptographically verified handshake from their new endpoint, we update
   * our directory and immediately broadcast the change to all connected peers.
   *
   * @param {{ pubkeyHex: string, endpoint: string, meshId?: string }} peer
   * @returns {boolean} true if the endpoint was updated (changed from cached value)
   */
  updatePeerEndpoint (peer) {
    // S6: the hello's endpoint is unproved. Where a signed announce, the registry or a config seed already
    // vouches for this key's endpoint, a different one from a hello changes nothing.
    const pinned = this._pinned.get(peer.pubkeyHex)
    if (pinned && !pinned.has(peer.endpoint)) {
      console.log(`[gossip] hello endpoint for ${peer.pubkeyHex.slice(0, 16)}... ignored: it differs from the registry/announce endpoint`)
      return false
    }
    const existing = this._directory.get(peer.pubkeyHex)
    const endpointChanged = !existing || existing.endpoint !== peer.endpoint ||
      (peer.endpoints !== undefined && JSON.stringify(existing.endpoints || []) !== JSON.stringify(this._altsOf(peer) || []))

    // Update the directory entry
    // Further endpoints: a handshake that just completed vouches for them. If the caller says nothing
    // about them, keep what we had for the same primary endpoint.
    const alts = peer.endpoints !== undefined ? this._altsOf(peer) : (existing && existing.endpoint === peer.endpoint ? existing.endpoints : null)
    this._directory.set(peer.pubkeyHex, {
      pubkeyHex: peer.pubkeyHex,
      endpoint: peer.endpoint,
      ...(alts ? { endpoints: alts } : {}),
      meshId: peer.meshId || existing?.meshId || this._meshId,
      lastSeen: Date.now()
    })

    // If endpoint changed, broadcast the update to all connected peers
    if (endpointChanged) {
      const updatedPeer = this._directory.get(peer.pubkeyHex)
      this.peerManager.broadcast({
        type: 'peers',
        peers: [updatedPeer]
      }, peer.pubkeyHex) // exclude the peer we just updated
    }

    return endpointChanged
  }

  /** @private */
  _handleMessage (pubkeyHex, message) {
    switch (message.type) {
      case 'getpeers':
        this._onGetPeers(pubkeyHex)
        break
      case 'peers':
        this._onPeers(pubkeyHex, message)
        break
      case 'announce':
        this._onAnnounce(pubkeyHex, message)
        break
    }
  }

  /** @private */
  _onGetPeers (pubkeyHex) {
    const peers = this.getDirectory()
      .filter(p => p.pubkeyHex !== pubkeyHex) // don't send them back to themselves
      .slice(0, this._maxPeersResponse)

    const conn = this.peerManager.peers.get(pubkeyHex)
    if (conn) {
      conn.send({ type: 'peers', peers })
    }
  }

  /**
   * @private — bound directory memory: when over the cap, evict the
   * oldest-by-lastSeen entries until back at the cap.
   */
  _evictDirectory () {
    if (this._directory.size <= this._maxDirectory) return
    const oldestFirst = [...this._directory.entries()].sort((a, b) => a[1].lastSeen - b[1].lastSeen)
    const toRemove = this._directory.size - this._maxDirectory
    for (let i = 0; i < toRemove; i++) { this._directory.delete(oldestFirst[i][0]); this._reach.delete(oldestFirst[i][0]) }
  }

  /** @private */
  _onPeers (pubkeyHex, message) {
    if (!Array.isArray(message.peers)) return
    // per-sender rate-limit — one peer can't push lists at us in a tight loop.
    if (!allowPerKey(this._lastPeersFrom, pubkeyHex, this._peersIntervalMs)) return
    // cap inbound list length — a peer can't flood us with a giant directory.
    const incoming = message.peers.slice(0, this._maxInboundPeers)

    for (const peer of incoming) {
      if (!peer.pubkeyHex || !peer.endpoint) continue
      if (peer.pubkeyHex === this._pubkeyHex) continue // skip self
      if (!this._endpointOk(peer.endpoint)) continue // keep junk/non-public endpoints out of the directory

      const isNew = !this._directory.has(peer.pubkeyHex)

      // Further endpoints in a relayed list are NOT trusted (the list is unsigned): keep only what a
      // verified source gave us for the same primary endpoint.
      const known = this._directory.get(peer.pubkeyHex)
      // An unsigned list never replaces a pinned (registry/announce/seed) primary endpoint.
      const pinnedEps = this._pinned.get(peer.pubkeyHex)
      if (known && pinnedEps && !pinnedEps.has(peer.endpoint)) continue
      const keptAlts = known && known.endpoint === peer.endpoint ? known.endpoints : null
      this._directory.set(peer.pubkeyHex, {
        pubkeyHex: peer.pubkeyHex,
        endpoint: peer.endpoint,
        ...(keptAlts ? { endpoints: keptAlts } : {}),
        meshId: peer.meshId || 'unknown',
        lastSeen: Date.now()
      })

      if (isNew) {
        this.emit('peer:discovered', {
          pubkeyHex: peer.pubkeyHex,
          endpoint: peer.endpoint,
          meshId: peer.meshId || 'unknown'
        })
      }
    }

    this._evictDirectory() //
    this.emit('peers:response', { peers: incoming, from: pubkeyHex })
  }

  /** @private */
  _onAnnounce (sourcePubkey, message) {
    if (!message.pubkeyHex || !message.endpoint || !message.timestamp || !message.signature) return

    // per-source-connection CPU guard — bound how many announces one peer can make
    // us process (and verify/relay) before we spend an ECDSA verification on it.
    if (!this._announceBuckets.take(sourcePubkey)) return

    // Dedup — don't process the same announcement twice
    const announceId = `${message.pubkeyHex}:${message.timestamp}`
    if (this._seenAnnounces.has(announceId)) return
    this._seenAnnounces.add(announceId)

    // Trim dedup set if it gets too large
    if (this._seenAnnounces.size > 10000) {
      const arr = [...this._seenAnnounces]
      this._seenAnnounces = new Set(arr.slice(arr.length - 5000))
    }

    // Check age
    const age = Date.now() - message.timestamp
    if (age > this._maxAge || age < -30000) return // too old or too far in the future

    // Verify signature
    const payload = `${message.pubkeyHex}:${message.endpoint}:${message.meshId || ''}:${message.timestamp}`
    const dataHex = Buffer.from(payload, 'utf8').toString('hex')

    try {
      const valid = verifyHash(dataHex, message.signature, message.pubkeyHex)
      if (!valid) return
    } catch {
      return // invalid signature format
    }

    // Skip self
    if (message.pubkeyHex === this._pubkeyHex) return

    // don't admit OR propagate an announce whose endpoint isn't a sane public ws
    // target. The signature proves key ownership, NOT endpoint ownership — without this a
    // node could self-sign an announce pointing the whole mesh at a victim (amplification).
    // Checked before the rate-limit so one bad announce can't burn a legit node's budget.
    if (!this._endpointOk(message.endpoint)) return

    // per-originator rate-limit, AFTER signature verification so only a genuinely
    // signed announce counts against the budget (an attacker can't spoof another node's
    // pubkey to poison its budget). Caps a node spamming self-announces with fresh ts.
    if (!allowPerKey(this._lastAnnounceFrom, message.pubkeyHex, this._announceOriginIntervalMs)) return

    // Further endpoints count only with a valid endpointsSig. A missing or bad one drops the list
    // and the primary endpoint still counts.
    const alts = this._verifiedAlternates(message)

    const isNew = !this._directory.has(message.pubkeyHex)
    this._pin(message.pubkeyHex, [message.endpoint, ...alts])

    this._directory.set(message.pubkeyHex, {
      pubkeyHex: message.pubkeyHex,
      endpoint: message.endpoint,
      ...(alts.length ? { endpoints: alts } : {}),
      meshId: message.meshId || 'unknown',
      lastSeen: Date.now()
    })
    this._evictDirectory() //

    if (isNew) {
      this.emit('peer:discovered', {
        pubkeyHex: message.pubkeyHex,
        endpoint: message.endpoint,
        ...(alts.length ? { endpoints: alts } : {}),
        meshId: message.meshId || 'unknown'
      })
    }

    // Re-broadcast to all peers except source, unless we have long been unable to reach the originator (local choice only)
    if (this._isLongUnreachable(message.pubkeyHex)) return
    this.peerManager.broadcast(message, sourcePubkey)
  }

  /**
   * @private — alternates from an announce, if (and only if) endpointsSig verifies over
   * `relay-federation/endpoints/v2:pubkey:endpoint1,endpoint2:meshId:timestamp`. Returns [] otherwise.
   */
  _verifiedAlternates (message) {
    const list = message.endpoints
    if (!Array.isArray(list) || list.length === 0 || list.length > MAX_ENDPOINTS || typeof message.endpointsSig !== 'string') return []
    if (!list.every(e => typeof e === 'string' && e.length <= 256)) return []
    try {
      const payload = `${ENDPOINTS_DOMAIN}:${message.pubkeyHex}:${list.join(',')}:${message.meshId || ''}:${message.timestamp}`
      if (!verifyHash(Buffer.from(payload, 'utf8').toString('hex'), message.endpointsSig, message.pubkeyHex)) return []
    } catch {
      return []
    }
    return sanitizeAlternates(list, message.endpoint).filter(e => this._endpointOk(e))
  }

  /** @private */
  _broadcastAnnounce () {
    const timestamp = Date.now()
    const payload = `${this._pubkeyHex}:${this._endpoint}:${this._meshId}:${timestamp}`
    const dataHex = Buffer.from(payload, 'utf8').toString('hex')
    const signature = signHash(dataHex, this._privKey)

    const message = {
      type: 'announce',
      pubkeyHex: this._pubkeyHex,
      endpoint: this._endpoint,
      meshId: this._meshId,
      timestamp,
      signature
    }
    // Further endpoints ride along with their own signature. The fields above and their signature are
    // unchanged, so an unmodified peer verifies and re-broadcasts the message as before.
    if (this._endpoints.length) {
      message.endpoints = this._endpoints
      const altPayload = `${ENDPOINTS_DOMAIN}:${this._pubkeyHex}:${this._endpoints.join(',')}:${this._meshId}:${timestamp}`
      message.endpointsSig = signHash(Buffer.from(altPayload, 'utf8').toString('hex'), this._privKey)
    }

    // Add to our own dedup set
    this._seenAnnounces.add(`${this._pubkeyHex}:${timestamp}`)

    this.peerManager.broadcast(message)

    // Record broadcast health — used by /status beacon indicator
    this._lastAnnounceAt = timestamp
    this._lastAnnounceReach = this.peerManager.connectedCount
      ? this.peerManager.connectedCount()
      : this.peerManager.peers.size
  }

  /** Timestamp of our most recent outbound announce (null if never). */
  get lastAnnounceAt () { return this._lastAnnounceAt }

  /** Number of peers our last announce reached. */
  get lastAnnounceReach () { return this._lastAnnounceReach }
}
