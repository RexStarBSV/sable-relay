import { PrivateKey } from '@bsv/sdk'
import { signHash, verifyHash } from '@relay-federation/common/crypto'

/**
 * Signed HTTP identity answer: GET /identity?nonce=<hex>
 *
 * Returns the bridge's public key, its advertised endpoints and the caller's nonce, signed by the
 * bridge key. A wallet that lists bridges can check over plain HTTP (also over an onion or a front)
 * that the address it reached is the bridge it expects. /status is not signed, so it cannot prove that.
 *
 * Uses the same signing code as the mesh handshake and check-endpoint (signHash / verifyHash from the
 * common package). The signed text is
 *   relay-federation/identity/v2 NL pubkey NL endpoints NL nonce NL timestamp NL host
 * (NL = newline), hex-encoded UTF-8. `host` is the Host header the caller dialed, so an answer given for one
 * address does not verify as an answer for another.
 */

export const NONCE_RE = /^[0-9a-f]{16,128}$/i

// Domain tag: the handshake, the gossip announce and the endpoints list all sign other texts with the same
// key, so this text starts with a tag none of them can produce. `host` is the Host the caller dialed.
export const IDENTITY_DOMAIN = 'relay-federation/identity/v2'

function payloadHex (pubkeyHex, endpoints, nonce, timestamp, host) {
  return Buffer.from(`${IDENTITY_DOMAIN}\n${pubkeyHex}\n${endpoints.join(',')}\n${nonce}\n${timestamp}\n${host || ''}`, 'utf8').toString('hex')
}

/**
 * @param {object} o
 * @param {string} o.wif bridge key
 * @param {string} o.pubkeyHex
 * @param {string|null} o.endpoint primary advertised endpoint (null for a leaf)
 * @param {string[]} [o.endpoints] further endpoints
 * @param {string} o.nonce 16 to 128 hex characters from the caller
 * @param {number} [o.timestamp] ms, default now
 * @returns {object} the answer
 */
export function createIdentityAnswer ({ wif, pubkeyHex, endpoint, endpoints = [], nonce, timestamp = Date.now(), host = null }) {
  if (typeof nonce !== 'string' || !NONCE_RE.test(nonce)) throw Object.assign(new Error('nonce must be 16 to 128 hex characters'), { status: 400 })
  const all = [endpoint, ...endpoints].filter(Boolean)
  const signature = signHash(payloadHex(pubkeyHex, all, nonce, timestamp, host), PrivateKey.fromWif(wif))
  return { type: 'identity', pubkeyHex, endpoint: endpoint || null, endpoints, nonce, timestamp, host: host || null, signature }
}

/**
 * Verify an identity answer. Checks the nonce is the one sent, the signature is by the stated key,
 * and (optionally) that the key is the expected one.
 * @returns {boolean}
 */
export function verifyIdentityAnswer (answer, { nonce, expectedPubkeyHex, expectedHost, maxAgeMs = 300000, now = Date.now() }) {
  try {
    if (!answer || answer.type !== 'identity' || answer.nonce !== nonce) return false
    if (expectedPubkeyHex && answer.pubkeyHex !== expectedPubkeyHex) return false
    if (expectedHost !== undefined && (answer.host || null) !== (expectedHost || null)) return false
    if (!Number.isFinite(answer.timestamp) || Math.abs(now - answer.timestamp) > maxAgeMs) return false
    const all = [answer.endpoint, ...(answer.endpoints || [])].filter(Boolean)
    return verifyHash(payloadHex(answer.pubkeyHex, all, answer.nonce, answer.timestamp, answer.host), answer.signature, answer.pubkeyHex)
  } catch {
    return false
  }
}
