import WebSocket from 'ws'
import { classifyEndpoint } from './endpoint-util.js'

/**
 * Probe a WebSocket endpoint for reachability.
 *
 * Opens a WebSocket connection, waits for the 'open' event,
 * then immediately closes. Returns true if reachable, false
 * if the connection fails or times out.
 *
 * @param {string} endpoint — WebSocket URL (ws:// or wss://)
 * @param {number} [timeoutMs=5000] — Probe timeout in milliseconds (30 s when the dial goes through a proxy agent)
 * @param {object} [opts]
 * @param {import('node:http').Agent} [opts.agent] — agent for the dial (Tor SOCKS agent)
 * @returns {Promise<boolean>} true if endpoint is reachable
 */
export async function probeEndpoint (endpoint, timeoutMs = 5000, opts = {}) {
  // Fail closed: an onion name is never handed to the OS resolver.
  if (classifyEndpoint(endpoint).kind === 'onion' && !opts.agent) return false
  if (opts.agent && timeoutMs === 5000) timeoutMs = 30000
  return new Promise((resolve) => {
    let settled = false

    let ws
    try {
      ws = new WebSocket(endpoint, {
        handshakeTimeout: timeoutMs,
        ...(opts.agent ? { agent: opts.agent } : {})
      })
    } catch {
      return resolve(false)
    }

    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      try { ws.close() } catch {}
      resolve(false)
    }, timeoutMs)

    ws.on('open', () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { ws.close() } catch {}
      resolve(true)
    })

    ws.on('error', () => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { ws.close() } catch {}
      resolve(false)
    })
  })
}
