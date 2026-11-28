import { randomBytes } from 'node:crypto'
import WebSocket from 'ws'
import { verifyHash } from '@relay-federation/common/crypto'
import { SUPPORTED_VERSIONS } from '@relay-federation/common/protocol'
import { classifyEndpoint } from './endpoint-util.js'

/**
 * Check that an endpoint leads to THIS bridge.
 *
 * Dials the endpoint (an onion through Tor, honouring the dial policy), sends a hello with a fresh
 * nonce, and checks that the challenge_response is signed over that nonce by our own key. A different
 * bridge, a front that forwards to the wrong place, or a dead address all fail. It does not complete
 * the handshake, so nothing is registered at the far end.
 *
 * @param {string} endpoint
 * @param {object} opts
 * @param {string} opts.pubkeyHex our compressed pubkey
 * @param {object} [opts.dialPolicy] from createDialPolicy (Tor agent); direct dial if omitted
 * @param {number} [opts.timeoutMs=30000]
 * @returns {Promise<{ endpoint: string, ok: boolean, error?: string, ms: number }>}
 */
export function checkEndpoint (endpoint, { pubkeyHex, dialPolicy, timeoutMs = 30000 }) {
  const started = Date.now()
  const finish = (ok, error) => ({ endpoint, ok, ...(error ? { error } : {}), ms: Date.now() - started })
  const c = classifyEndpoint(endpoint)
  if (c.kind === 'invalid' || c.kind === 'placeholder' || c.kind === 'onion-invalid') {
    return Promise.resolve(finish(false, `not a usable endpoint (${c.kind})`))
  }
  if (c.kind === 'onion' && !(dialPolicy && dialPolicy.hasTor)) {
    return Promise.resolve(finish(false, 'onion endpoint needs Tor: set tor.socks'))
  }
  const agent = dialPolicy ? dialPolicy.agentFor(endpoint, 'check') : undefined
  return new Promise((resolve) => {
    let done = false
    let ws
    const end = (ok, error) => {
      if (done) return
      done = true
      clearTimeout(timer)
      try { ws && ws.terminate() } catch {}
      resolve(finish(ok, error))
    }
    const timer = setTimeout(() => end(false, 'timeout'), timeoutMs)
    const nonce = randomBytes(32).toString('hex')
    try {
      ws = new WebSocket(endpoint, { handshakeTimeout: timeoutMs, ...(agent ? { agent } : {}) })
    } catch (e) {
      return end(false, e.message)
    }
    ws.on('error', (e) => end(false, e.message))
    ws.on('close', () => end(false, 'closed before answering'))
    ws.on('open', () => {
      ws.send(JSON.stringify({ type: 'hello', pubkey: pubkeyHex, nonce, versions: SUPPORTED_VERSIONS, endpoint }))
    })
    ws.on('message', (data) => {
      let msg
      try { msg = JSON.parse(data.toString()) } catch { return end(false, 'answer is not JSON') }
      if (msg.type === 'error') return end(false, `the bridge refused the hello: ${msg.error}`)
      if (msg.type !== 'challenge_response') return end(false, `unexpected answer: ${msg.type}`)
      if (msg.pubkey !== pubkeyHex) return end(false, 'a different bridge answered (another key)')
      try {
        if (!verifyHash(nonce, msg.signature, msg.pubkey)) return end(false, 'bad signature')
      } catch {
        return end(false, 'bad signature')
      }
      end(true)
    })
  })
}
