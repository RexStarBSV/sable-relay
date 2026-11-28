import { EventEmitter } from 'node:events'
import { verifyHeaderPow, workForBits } from './chain-tracker.js'

/**
 * HeaderRelay — syncs block headers between peers.
 *
 * Uses the PeerManager's message infrastructure to:
 * - Announce our best header to new peers (triggered by hello handshake)
 * - Request missing headers from peers that are ahead
 * - Respond to header requests from peers that are behind
 * - Re-announce to all peers after syncing new headers
 *
 * Message types:
 *   header_announce — { type, height, hash }
 *   header_request  — { type, fromHeight }
 *   headers         — { type, headers: [{ height, hash, prevHash }] }
 *
 * Events:
 *   'header:sync'   — { pubkeyHex, added, bestHeight }
 *   'header:behind' — { pubkeyHex, theirHeight, ourHeight }
 */
export class HeaderRelay extends EventEmitter {
  /**
   * @param {import('./peer-manager.js').PeerManager} peerManager
   * @param {object} [opts]
   * @param {number} [opts.maxBatch=500] — Max headers per response
   */
  constructor (peerManager, opts = {}) {
    super()
    this.peerManager = peerManager
    /** @type {Map<number, { height: number, hash: string, prevHash: string }>} */
    this.headers = new Map()
    this.bestHeight = -1
    this.bestHash = null
    this._maxBatch = opts.maxBatch || 500
    // gate: { onAnnounce(pubkeyHex, msg), onHeaders(pubkeyHex, msg) }. When set, mesh header_announce and
    // headers messages go to the gate instead of being added unchecked (all-Tor mode: lib/header-source.js
    // checks proof of work and the link, then calls addHeaders with only the headers that passed).
    this._gate = opts.gate || null

    this.peerManager.on('peer:message', ({ pubkeyHex, message }) => {
      this._handleMessage(pubkeyHex, message)
    })
  }

  /**
   * Add a single header to the local store.
   * First seen wins at a height only while the headers have no proof-of-work fields to compare. A header with all
   * six fields whose chain (back to a stored header) has strictly more total work than the stored chain from the
   * fork point replaces it, so a bridge follows a reorg instead of keeping its first header per height forever.
   * @returns {boolean} true if added, false if duplicate or invalid
   */
  addHeader (header) {
    const same = this.headers.get(header.height)
    if (same) {
      if (same.hash === header.hash) return false
      return this._side(header)
    }

    // Validate prevHash chain if we have the previous header
    if (header.height > 0 && this.headers.has(header.height - 1)) {
      const prev = this.headers.get(header.height - 1)
      if (prev.hash !== header.prevHash) return this._side(header)
    }

    this.headers.set(header.height, header)
    if (header.height > this.bestHeight) {
      this.bestHeight = header.height
      this.bestHash = header.hash
    }
    this._reconnect(header)
    return true
  }

  /** Keep a competing header (full fields, valid PoW) by hash; adopt its branch if it has strictly more work. */
  _side (header) {
    if (!verifyHeaderPow(header)) return false
    if (!this._alt) this._alt = new Map()
    if (this._alt.size >= 2000) this._alt.delete(this._alt.keys().next().value)
    this._alt.set(header.hash, header)
    return this._tryAdoptBranch(header)
  }

  _tryAdoptBranch (tipHeader) {
    const branch = []
    let cur = tipHeader
    let fork = null
    while (cur) {
      branch.push(cur)
      const main = this.headers.get(cur.height - 1)
      if (main && main.hash === cur.prevHash) { fork = cur.height - 1; break }
      const next = this._alt && this._alt.get(cur.prevHash)
      if (!next || next.height !== cur.height - 1) return false
      cur = next
    }
    if (fork === null) return false
    branch.reverse()
    let branchWork = 0n
    for (const b of branch) branchWork += workForBits(b.bits)
    let mainWork = 0n
    for (let h = fork + 1; h <= this.bestHeight; h++) {
      const m = this.headers.get(h)
      if (!m || !Number.isInteger(m.bits)) return false // stored headers without work fields cannot be compared
      mainWork += workForBits(m.bits)
    }
    if (branchWork <= mainWork) return false
    for (let h = fork + 1; h <= this.bestHeight; h++) this.headers.delete(h)
    for (const b of branch) { this.headers.set(b.height, b); this._alt.delete(b.hash) }
    this.bestHeight = branch[branch.length - 1].height
    this.bestHash = branch[branch.length - 1].hash
    return true
  }

  /** After a header is stored, a kept side header that now connects may complete a heavier branch. */
  _reconnect (header) {
    if (!this._alt || this._alt.size === 0) return
    for (const a of this._alt.values()) {
      if (a.height > header.height && this._tryAdoptBranch(a)) return
    }
  }

  /**
   * Add multiple headers (sorts by height first).
   * @returns {number} count of headers added
   */
  addHeaders (headers) {
    let added = 0
    const sorted = [...headers].sort((a, b) => a.height - b.height)
    for (const h of sorted) {
      if (this.addHeader(h)) added++
    }
    return added
  }

  /** Set or clear the gate after construction (cli.js builds the relay before it knows the mode). */
  setGate (gate) { this._gate = gate || null }

  /** Get the best (highest) header, or null. */
  getBestHeader () {
    if (this.bestHeight < 0) return null
    return this.headers.get(this.bestHeight)
  }

  /** Get header at a specific height, or null. */
  getHeader (height) {
    return this.headers.get(height) || null
  }

  /**
   * Announce our best header to all connected peers.
   * @returns {number} peers notified
   */
  announceToAll () {
    return this.peerManager.broadcast({
      type: 'header_announce',
      height: this.bestHeight,
      hash: this.bestHash
    })
  }

  /** @private */
  _announceToPeer (pubkeyHex) {
    const conn = this.peerManager.peers.get(pubkeyHex)
    if (conn) {
      conn.send({
        type: 'header_announce',
        height: this.bestHeight,
        hash: this.bestHash
      })
    }
  }

  /** @private */
  _handleMessage (pubkeyHex, message) {
    switch (message.type) {
      case 'hello':
        // Inbound peer completed handshake — announce our best header
        this._announceToPeer(pubkeyHex)
        break
      case 'header_announce':
        this._onHeaderAnnounce(pubkeyHex, message)
        break
      case 'header_request':
        this._onHeaderRequest(pubkeyHex, message)
        break
      case 'headers':
        this._onHeaders(pubkeyHex, message)
        break
    }
  }

  /** @private */
  _onHeaderAnnounce (pubkeyHex, msg) {
    if (!Number.isInteger(msg.height)) return
    if (this._gate) { this._gate.onAnnounce(pubkeyHex, msg); return }
    if (msg.height > this.bestHeight) {
      // We're behind — request missing headers
      const conn = this.peerManager.peers.get(pubkeyHex)
      if (conn) {
        conn.send({
          type: 'header_request',
          fromHeight: this.bestHeight + 1
        })
      }
      this.emit('header:behind', {
        pubkeyHex,
        theirHeight: msg.height,
        ourHeight: this.bestHeight
      })
    } else if (msg.height < this.bestHeight) {
      // We're ahead — announce back so they can sync from us
      this._announceToPeer(pubkeyHex)
    }
  }

  /** @private */
  _onHeaderRequest (pubkeyHex, msg) {
    let from = Number(msg.fromHeight)
    if (!Number.isInteger(from)) return
    if (from < 0) from = 0
    if (from > this.bestHeight) return
    const headers = []
    for (let h = from; h <= this.bestHeight && headers.length < this._maxBatch; h++) {
      const header = this.headers.get(h)
      if (header) headers.push(header)
    }
    if (headers.length > 0) {
      const conn = this.peerManager.peers.get(pubkeyHex)
      if (conn) {
        conn.send({ type: 'headers', headers })
      }
    }
  }

  /** @private */
  _onHeaders (pubkeyHex, msg) {
    if (!Array.isArray(msg.headers)) return
    if (this._gate) { this._gate.onHeaders(pubkeyHex, msg); return }
    const added = this.addHeaders(msg.headers)
    if (added > 0) {
      this.emit('header:sync', {
        pubkeyHex,
        added,
        bestHeight: this.bestHeight,
        headers: msg.headers
      })
      // If we got a full batch, tell the source our new height so they send more
      if (msg.headers.length >= this._maxBatch) {
        this._announceToPeer(pubkeyHex)
      }
      // Re-announce to all peers except the source
      this.peerManager.broadcast({
        type: 'header_announce',
        height: this.bestHeight,
        hash: this.bestHash
      }, pubkeyHex)
    }
  }
}
