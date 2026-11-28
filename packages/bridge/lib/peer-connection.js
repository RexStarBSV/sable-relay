import WebSocket from 'ws'
import { EventEmitter } from 'node:events'
import { classifyEndpoint } from './endpoint-util.js'

/**
 * PeerConnection — wraps a WebSocket connection to a single peer.
 *
 * JSON message framing: all messages are JSON objects with a `type` field.
 * Supports both outbound (we connect to them) and inbound (they connect to us).
 *
 * Events:
 *   'message'  — { type, ...payload } parsed JSON message
 *   'open'     — connection established
 *   'close'    — connection closed
 *   'error'    — connection error
 */
export class PeerConnection extends EventEmitter {
  /**
   * @param {object} opts
   * @param {string} opts.endpoint - WSS endpoint of the peer
   * @param {string} opts.pubkeyHex - Peer's compressed pubkey (hex)
   * @param {WebSocket} [opts.socket] - Existing socket (for inbound connections)
   * @param {string[]} [opts.endpoints] - Ordered endpoints to try (outbound). Defaults to [endpoint].
   *   After a failed attempt the next one is tried before backing off further.
   * @param {(endpoint: string) => import('node:http').Agent|undefined} [opts.agentFor] - Agent for a
   *   dial (Tor SOCKS agent). An onion endpoint with no agent is never dialed (fail closed).
   * @param {number} [opts.longBackoffAfter=10] - After this many failures in a row the retry delay cap rises
   * @param {number} [opts.longBackoffMs=600000] - ... to this
   */
  constructor (opts) {
    super()
    this.endpoint = opts.endpoint
    this.pubkeyHex = opts.pubkeyHex
    this.ws = opts.socket || null
    this.connected = false
    this._reconnectTimer = null
    this._reconnectDelay = 5000
    this._maxReconnectDelay = 60000
    this._endpoints = Array.isArray(opts.endpoints) && opts.endpoints.length ? [...opts.endpoints] : [opts.endpoint]
    this._epIndex = Math.max(0, this._endpoints.indexOf(opts.endpoint))
    this._agentFor = typeof opts.agentFor === 'function' ? opts.agentFor : null
    this._longBackoffAfter = opts.longBackoffAfter ?? 10
    this._longBackoffMs = opts.longBackoffMs ?? 600000
    this._failures = 0 // consecutive failed attempts (reset on open)
    this._shouldReconnect = !opts.socket // only auto-reconnect outbound
    this._destroyed = false
    // A peer that stops reading would otherwise make ws queue every message we send it, without limit.
    // Past this many queued bytes the socket is dropped (an outbound peer reconnects as after any close).
    this._maxBufferedBytes = opts.maxBufferedBytes || 64 * 1024 * 1024

    if (opts.socket) {
      this._attachListeners(opts.socket)
      this.connected = opts.socket.readyState === WebSocket.OPEN
    }
  }

  /** Connect to the peer (outbound only). */
  connect () {
    if (this._destroyed) return
    if (this.ws && this.ws.readyState === WebSocket.OPEN) return

    try {
      this.endpoint = this._endpoints[this._epIndex] ?? this.endpoint
      let agent
      if (this._agentFor) agent = this._agentFor(this.endpoint)
      if (!agent && classifyEndpoint(this.endpoint).kind === 'onion') {
        // Fail closed: never let the OS resolver see an onion name.
        throw new Error('onion endpoint needs Tor (tor.socks); not dialed')
      }
      this.ws = new WebSocket(this.endpoint, {
        perMessageDeflate: false,
        ...(agent ? { agent } : {})
      })
      this._attachListeners(this.ws)
    } catch (err) {
      this.emit('error', err)
      this._noteFailure()
      this._scheduleReconnect()
    }
  }

  /** Send a JSON message to the peer. */
  send (msg) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return false
    }
    if (this.ws.bufferedAmount > this._maxBufferedBytes) {
      console.warn(`[peer] ${String(this.pubkeyHex).slice(0, 16)}... not reading: ${this.ws.bufferedAmount} bytes queued, dropping the connection`)
      this.ws.terminate()
      return false
    }
    this.ws.send(JSON.stringify(msg))
    return true
  }

  /** Close the connection permanently (no reconnect). */
  destroy () {
    this._destroyed = true
    this._shouldReconnect = false
    clearTimeout(this._reconnectTimer)
    if (this.ws) {
      this.ws.close()
      this.ws = null
    }
    this.connected = false
  }

  _attachListeners (ws) {
    ws.on('open', () => {
      this.connected = true
      this._opened = true
      this._failures = 0
      this._reconnectDelay = 5000 // reset backoff on success
      console.log(`[ws-out] ${this.endpoint} extensions="${ws.extensions || ''}"`)
      this.emit('open')
    })

    ws.on('message', (data) => {
      try {
        const msg = JSON.parse(data.toString())
        if (msg && typeof msg.type === 'string') {
          this.emit('message', msg)
        }
      } catch (err) {
        // Ignore non-JSON messages
      }
    })

    ws.on('close', () => {
      this.connected = false
      if (this._shouldReconnect && !this._opened) this._noteFailure()
      this._opened = false
      this.emit('close')
      this._scheduleReconnect()
    })

    ws.on('error', (err) => {
      this.emit('error', err)
    })
  }

  /** A dial attempt failed: count it and rotate to the next endpoint, if there is one. */
  _noteFailure () {
    if (this._failureNoted) return
    this._failureNoted = true
    this._failures++
    if (this._endpoints.length > 1) this._epIndex = (this._epIndex + 1) % this._endpoints.length
    setImmediate(() => { this._failureNoted = false })
  }

  _scheduleReconnect () {
    if (!this._shouldReconnect || this._destroyed) return
    clearTimeout(this._reconnectTimer)
    this._reconnectTimer = setTimeout(() => {
      this.connect()
    }, this._reconnectDelay)
    // Exponential backoff, capped
    const cap = this._failures >= this._longBackoffAfter ? this._longBackoffMs : this._maxReconnectDelay
    this._reconnectDelay = Math.min(this._reconnectDelay * 2, cap)
  }
}
