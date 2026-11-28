import { EventEmitter } from 'node:events'
import http from 'node:http'
import { WebSocketServer } from 'ws'
import { PeerConnection } from './peer-connection.js'
import { buildNotRegisteredError, shouldRemind } from './registration-notice.js'
import { pickDialOrder } from './endpoint-util.js'

/**
 * PeerManager — manages multiple peer connections.
 *
 * Handles:
 * - Outbound connections to discovered peers
 * - Inbound connections from other bridges (via WSS server)
 * - Broadcasting messages to all connected peers
 * - Peer lifecycle (connect, disconnect, reconnect)
 *
 * Events:
 *   'peer:connect'    — { pubkeyHex, endpoint }
 *   'peer:disconnect' — { pubkeyHex, endpoint }
 *   'peer:message'    — { pubkeyHex, message }
 *   'peer:error'      — { pubkeyHex, error }
 */
export class PeerManager extends EventEmitter {
  /**
   * @param {object} [opts]
   */
  constructor () {
    super()
    /** @type {Map<string, PeerConnection>} pubkeyHex → PeerConnection */
    this.peers = new Map()
    this._server = null
    /** @type {Map<string, number>} pubkeyHex → last registration-reminder ts ( throttle) */
    this._reminderState = new Map()
    /** Dial settings: { agentFor(endpoint) -> agent|undefined, hasTor, preferOnion } (see lib/dial-policy.js) */
    this._dial = { agentFor: null, hasTor: false, preferOnion: true }
  }

  /**
   * Set how outbound dials are made (Tor agent, onion ordering). Optional; without it
   * connectToPeer behaves as before.
   * @param {{ agentFor?: Function, hasTor?: boolean, preferOnion?: boolean }} dial
   */
  setDialOptions (dial) {
    this._dial = { agentFor: dial.agentFor || null, hasTor: dial.hasTor === true, preferOnion: dial.preferOnion !== false }
  }

  /**
   * Connect to a discovered peer (outbound).
   *
   * @param {object} peer - Peer from buildPeerList()
   * @param {string} peer.pubkeyHex
   * @param {string} peer.endpoint
   * @param {string[]} [peer.endpoints] - further endpoints for the same peer (tried in order)
   * @returns {PeerConnection|null} The connection, or null if already connected
   */
  connectToPeer (peer) {
    if (this.peers.has(peer.pubkeyHex)) {
      return this.peers.get(peer.pubkeyHex)
    }

    let endpoints
    let endpoint = peer.endpoint
    if (Array.isArray(peer.endpoints) && peer.endpoints.length) {
      endpoints = pickDialOrder([peer.endpoint, ...peer.endpoints], { hasTor: this._dial.hasTor, preferOnion: this._dial.preferOnion })
      if (endpoints.length === 0) return null // nothing this bridge can reach (e.g. onion only, no Tor)
      endpoint = endpoints[0]
    }

    const conn = new PeerConnection({
      endpoint,
      endpoints,
      pubkeyHex: peer.pubkeyHex,
      agentFor: this._dial.agentFor
    })

    this._attachPeerEvents(conn)
    this.peers.set(peer.pubkeyHex, conn)
    conn.connect()

    return conn
  }

  /**
   * Accept an inbound peer connection.
   *
   * @param {WebSocket} socket - Incoming WebSocket
   * @param {string} pubkeyHex - Peer's pubkey (from handshake)
   * @param {string} endpoint - Peer's advertised endpoint
   * @param {string[]} [endpoints] - Peer's further endpoints, from a hello whose handshake completed
   * @returns {PeerConnection|null}
   */
  acceptPeer (socket, pubkeyHex, endpoint, endpoints) {
    if (this.peers.has(pubkeyHex)) {
      // Already connected — close the duplicate
      socket.close()
      return null
    }

    const conn = new PeerConnection({
      endpoint,
      pubkeyHex,
      socket
    })

    if (endpoints && endpoints.length) conn.alternates = endpoints
    this._attachPeerEvents(conn)
    this.peers.set(pubkeyHex, conn)

    return conn
  }

  /**
   * Disconnect a specific peer.
   *
   * @param {string} pubkeyHex
   */
  disconnectPeer (pubkeyHex) {
    const conn = this.peers.get(pubkeyHex)
    if (conn) {
      conn.destroy()
      this.peers.delete(pubkeyHex)
    }
  }

  /**
   * Broadcast a message to all connected peers.
   *
   * @param {object} msg - JSON message with `type` field
   * @param {string} [excludePubkey] - Optional pubkey to exclude (e.g. message source)
   * @returns {number} Number of peers the message was sent to
   */
  broadcast (msg, excludePubkey) {
    let sent = 0
    for (const [pubkeyHex, conn] of this.peers) {
      if (pubkeyHex === excludePubkey) continue
      if (conn.send(msg)) sent++
    }
    return sent
  }

  /**
   * Get count of currently connected peers.
   * @returns {number}
   */
  connectedCount () {
    let count = 0
    for (const conn of this.peers.values()) {
      if (conn.connected) count++
    }
    return count
  }

  /**
   * Start a WebSocket server for inbound connections.
   *
   * @param {object} opts
   * @param {number} opts.port - Port to listen on
   * @param {string} [opts.host='0.0.0.0'] - Host to bind to
   * @param {boolean} [opts.startGossipListener] - When strictly === false, skip
   *   the inbound WebSocket server entirely (g-192 V3 personal mode). Defaults
   *   to running. The caller (cli.js applyModeDefaults) owns the default.
   * @param {string[]} [opts.trustedInboundSources] - addresses of fronts (Tor, a VPS tunnel, a local
   *   proxy) whose connections all share one source address. Those get preAuthPerTrustedSource
   *   (default 64) pre-auth sockets instead of 10. The total cap of 300 still applies.
   * @param {number} [opts.preAuthPerTrustedSource=64]
   * @param {(nonce: string) => object} [opts.identityHandler] - when set, the mesh listener also answers
   *   plain `GET /identity?nonce=<hex>` with this signed answer (every other plain HTTP request gets
   *   426 as before). Lets a wallet verify the bridge over HTTP on the mesh port.
   * @returns {Promise<void>}
   */
  startServer (opts) {
    // g-192 V3: dumb-executor gate. cli.js applyModeDefaults sets this to false
    // in personal mode; we never default it here (R2 pack catch — defaulting
    // ?? true would silently re-enable gossip and defeat --personal).
    if (opts.startGossipListener === false) {
      return Promise.resolve()
    }
    return new Promise((resolve, reject) => {
      // Cap inbound WS frames (ws default is 100 MiB), sized to the largest tx a bridge relays.
      const WS_MAX_FRAME_BYTES = 24 * 1024 * 1024
      if (typeof opts.identityHandler === 'function') {
        const httpServer = http.createServer((req, res) => {
          let nonce = null
          try {
            const u = new URL(req.url, 'http://x')
            if (req.method === 'GET' && u.pathname === '/identity') nonce = u.searchParams.get('nonce') || ''
          } catch {}
          if (nonce === null) {
            res.writeHead(426, { 'Content-Type': 'text/plain' })
            res.end('Upgrade Required')
            return
          }
          try {
            const answer = JSON.stringify(opts.identityHandler(nonce, { host: req.headers.host || null }))
            res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
            res.end(answer)
          } catch (e) {
            res.writeHead(e.status || 500, { 'Content-Type': 'application/json' })
            res.end(JSON.stringify({ error: e.status === 400 ? e.message : 'internal error' }))
          }
        })
        httpServer.headersTimeout = 10000
        httpServer.requestTimeout = 15000
        this._server = new WebSocketServer({ server: httpServer, perMessageDeflate: opts.perMessageDeflate ?? false, maxPayload: WS_MAX_FRAME_BYTES })
        httpServer.on('listening', () => resolve())
        httpServer.on('error', (err) => reject(err))
        httpServer.listen(opts.port, opts.host || '0.0.0.0')
      } else {
        this._server = new WebSocketServer({
          port: opts.port,
          host: opts.host || '0.0.0.0',
          perMessageDeflate: opts.perMessageDeflate ?? false,
          maxPayload: WS_MAX_FRAME_BYTES
        })

        this._server.on('listening', () => resolve())
        this._server.on('error', (err) => reject(err))
      }

      // H-3: track pre-auth (not-yet-handshaked) connections per IP + globally
      const preAuth = new Map() // ip → Set<ws>
      let preAuthTotal = 0
      const MAX_PRE_AUTH_PER_IP = opts.maxPreAuthPerIp ?? 10
      const MAX_PRE_AUTH_TOTAL = opts.maxPreAuthTotal ?? 300
      const normIp = (a) => String(a).replace(/^::ffff:/i, '')
      const trusted = new Set((opts.trustedInboundSources || []).map(normIp))
      const perTrusted = Number.isInteger(opts.preAuthPerTrustedSource) && opts.preAuthPerTrustedSource > 0 ? opts.preAuthPerTrustedSource : 64

      this._server.on('connection', (ws, req) => {
        const remote = req?.socket?.remoteAddress || 'unknown'

        // H-3: reject if IP or global pre-auth cap exceeded
        const ipSet = preAuth.get(remote) || new Set()
        const perIpCap = trusted.has(normIp(remote)) ? perTrusted : MAX_PRE_AUTH_PER_IP
        if (ipSet.size >= perIpCap || preAuthTotal >= MAX_PRE_AUTH_TOTAL) {
          ws.close()
          console.log(`[ws-in] ${remote} rejected — pre-auth limit (ip=${ipSet.size} total=${preAuthTotal})`)
          return
        }
        ipSet.add(ws); preAuth.set(remote, ipSet); preAuthTotal++
        let _preAuthReleased = false
        const releasePreAuth = () => {
          if (_preAuthReleased) return
          _preAuthReleased = true
          const s = preAuth.get(remote)
          if (s) { s.delete(ws); if (s.size === 0) preAuth.delete(remote) }
          preAuthTotal = Math.max(0, preAuthTotal - 1)
        }
        ws.once('close', releasePreAuth)

        console.log(`[ws-in] ${remote} extensions="${ws.extensions || ''}"`)
        // Inbound connections: full challenge-response handshake if available,
        // otherwise fall back to basic hello exchange.
        const timeout = setTimeout(() => {
          ws.close() // No hello within 10 seconds
        }, 10000)
        timeout.unref?.() // an idle pre-auth timeout shouldn't pin process exit (clean shutdown/tests)

        ws.once('message', (data) => {
          clearTimeout(timeout)
          try {
            const msg = JSON.parse(data.toString())
            if (msg.type !== 'hello' || !msg.pubkey || !msg.endpoint) {
              ws.close()
              return
            }

            // If cryptographic handshake is available, use it
            if (opts.handshake && msg.nonce && Array.isArray(msg.versions)) {
              const isSeed = opts.seedEndpoints && opts.seedEndpoints.has(msg.endpoint)
              const result = opts.handshake.handleHello(msg, isSeed ? null : opts.registeredPubkeys)
              if (result.error) {
                // turn an opaque `not_registered` rejection into an actionable
                // beacon-registration reminder — the handshake is the only channel an
                // unregistered node has with us (it can't receive gossip while rejected).
                if (result.error === 'not_registered') {
                  ws.send(JSON.stringify(buildNotRegisteredError()))
                  if (shouldRemind(this._reminderState, msg.pubkey)) {
                    console.log(`[registry] reminded unregistered peer ${String(msg.pubkey).slice(0, 16)}... (${msg.endpoint}) to run on-chain beacon registration`)
                  }
                } else {
                  ws.send(JSON.stringify({ type: 'error', error: result.error }))
                }
                ws.close()
                return
              }

              // Send challenge_response
              ws.send(JSON.stringify(result.message))

              // Wait for verify
              const verifyTimeout = setTimeout(() => { ws.close() }, 10000)
              verifyTimeout.unref?.()
              ws.once('message', (data2) => {
                clearTimeout(verifyTimeout)
                try {
                  const verifyMsg = JSON.parse(data2.toString())
                  const verifyResult = opts.handshake.handleVerify(verifyMsg, result.nonce, result.peerPubkey)
                  if (verifyResult.error) {
                    ws.send(JSON.stringify({ type: 'error', error: verifyResult.error }))
                    ws.close()
                    return
                  }

                  // Tie-break duplicate connections by pubkey
                  const existing = this.peers.get(result.peerPubkey)
                  if (existing) {
                    // If existing connection is dead (reconnecting), prefer new working connection
                    if (!existing.connected) {
                      existing._shouldReconnect = false
                      existing.destroy()
                      this.peers.delete(result.peerPubkey)
                    } else if (opts.pubkeyHex < result.peerPubkey) {
                      // Lower pubkey keeps outbound — reject this inbound
                      ws.close()
                      return
                    } else {
                      // Higher pubkey keeps inbound — drop existing outbound
                      existing._shouldReconnect = false
                      existing.destroy()
                      this.peers.delete(result.peerPubkey)
                    }
                  }

                  // Handshake complete — release pre-auth slot and accept peer
                  ws.removeListener('close', releasePreAuth); releasePreAuth()
                  // Learn seed pubkeys so they pass registry check on future connections
                  if (isSeed && opts.registeredPubkeys && !opts.registeredPubkeys.has(result.peerPubkey)) {
                    opts.registeredPubkeys.add(result.peerPubkey)
                  }
                  // The hello's further endpoints are NOT taken as proved. The handshake signs only the two nonces, so a
                  // man in the middle can relay it and attach its own list to the hello. Alternates come only from an
                  // announce whose endpointsSig verifies (gossip.js), which binds the list to the key.
                  const alternates = []
                  const conn = this.acceptPeer(ws, result.peerPubkey, msg.endpoint, alternates)
                  if (conn) {
                    conn.authenticated = true // crypto handshake done with a registered (or seed) key
                    conn.accepted = true // crypto peer: may relay mesh messages (and, being authenticated, counts as a header voice)
                    conn.protocolVersion = result.selectedVersion // for version-gated features (PEX, v1.1+)
                    this.emit('peer:connect', { pubkeyHex: result.peerPubkey, endpoint: msg.endpoint, ...(alternates.length ? { endpoints: alternates } : {}) })
                    conn.emit('message', msg)
                  }
                } catch {
                  ws.close()
                }
              })
            } else if (opts.handshake && opts.refuseLegacyHello === true) {
              // A hello with no nonce or versions proves nothing about the key it names. Refused when configured
              // (default on for an onion-only bridge; releases of the original bridge before 0.1.3 send this form).
              ws.send(JSON.stringify({ type: 'error', error: 'handshake_required' }))
              ws.close()
              console.log(`[ws-in] ${remote} refused: legacy hello (no nonce or versions) and refuseLegacyHello is on`)
            } else {
              // Legacy hello — accept without crypto verification; release pre-auth slot
              ws.removeListener('close', releasePreAuth); releasePreAuth()
              // Legacy hello — accepted without crypto verification for now (dual-stack). This
              // path is DEPRECATED and will be hard-rejected in a future release; warn so operators
              // upgrade their peers to the crypto handshake before it is removed. (Hard-rejecting
              // now would partition a mixed-version mesh during an upgrade.)
              console.warn(`[ws-in] DEPRECATED legacy (no-crypto) hello from ${msg.pubkey ? msg.pubkey.slice(0, 16) : '?'}... @ ${msg.endpoint || '?'} — upgrade this peer; the crypto handshake will become mandatory`)
              const conn = this.acceptPeer(ws, msg.pubkey, msg.endpoint)
              if (conn) {
                // Legacy (no-crypto) peer, reached only when refuseLegacyHello is off. It may relay mesh
                // messages (so the message gate does not silently starve it), but it is NOT `authenticated`,
                // so it never counts as a header voice or in any crypto-trust decision.
                conn.accepted = true
                releasePreAuth()
                if (opts.pubkeyHex && opts.endpoint) {
                  ws.send(JSON.stringify({
                    type: 'hello',
                    pubkey: opts.pubkeyHex,
                    endpoint: opts.endpoint
                  }))
                }
                this.emit('peer:connect', { pubkeyHex: msg.pubkey, endpoint: msg.endpoint })
                conn.emit('message', msg)
              }
            }
          } catch {
            ws.close()
          }
        })
      })
    })
  }

  /**
   * Stop the WebSocket server and disconnect all peers.
   */
  async shutdown () {
    for (const [pubkeyHex, conn] of this.peers) {
      conn.destroy()
    }
    this.peers.clear()

    if (this._server) {
      const httpServer = this._server.options?.server
      await new Promise(resolve => this._server.close(resolve))
      if (httpServer && httpServer.listening) await new Promise(resolve => { httpServer.close(resolve); httpServer.closeAllConnections?.() })
      this._server = null
    }
  }

  _attachPeerEvents (conn) {
    conn.on('message', (msg) => {
      // Only a peer that completed an accepted handshake may inject mesh messages. `accepted` is set by the
      // crypto handshake (inbound + outbound) and by the legacy no-crypto accept when that is permitted; it is
      // strictly broader than `authenticated` (crypto only), which still gates header-voice and crypto trust.
      if (!conn.accepted) return
      this.emit('peer:message', { pubkeyHex: conn.pubkeyHex, message: msg })
    })

    conn.on('close', () => {
      conn.authenticated = false
      conn.accepted = false
      // Only remove from map if the connection won't auto-reconnect.
      // Keeping reconnecting peers in the map prevents gossip from
      // creating duplicate PeerConnections for the same pubkey.
      if (!conn._shouldReconnect || conn._destroyed) {
        // Only delete if the map still holds THIS connection (not a replacement)
        if (this.peers.get(conn.pubkeyHex) === conn) {
          this.peers.delete(conn.pubkeyHex)
        }
      }
      this.emit('peer:disconnect', { pubkeyHex: conn.pubkeyHex, endpoint: conn.endpoint })
    })

    conn.on('error', (err) => {
      this.emit('peer:error', { pubkeyHex: conn.pubkeyHex, error: err })
    })
  }
}
