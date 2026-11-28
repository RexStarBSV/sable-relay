import { encode, decode } from 'cborg'
import { createHash } from 'node:crypto'
import { PROTOCOL_PREFIX, BEACON_ADDRESS, BEACON_SATOSHIS, VALID_CAPABILITIES } from '@relay-federation/common/protocol'

const REQUIRED_REGISTER_FIELDS = ['action', 'endpoint', 'pubkey', 'capabilities', 'versions', 'network_version', 'stake_txid', 'mesh_id', 'timestamp']
const REQUIRED_DEREGISTER_FIELDS = ['action', 'pubkey', 'reason', 'timestamp']

/** Optional `endpoints` field: at most this many further endpoints, each at most this many bytes. */
export const MAX_RECORD_ENDPOINTS = 4
export const MAX_RECORD_ENDPOINT_BYTES = 128

const B32 = 'abcdefghijklmnopqrstuvwxyz234567'

/** True for a valid v3 onion host name (56 base32 chars, version 3, SHA3-256 checksum, no subdomain). */
export function isValidOnionV3Host (host) {
  const h = String(host).toLowerCase()
  if (!h.endsWith('.onion')) return false
  const label = h.slice(0, -6)
  if (label.length !== 56) return false
  let bits = 0; let acc = 0
  const raw = []
  for (const ch of label) {
    const v = B32.indexOf(ch)
    if (v < 0) return false
    acc = (acc << 5) | v; bits += 5
    if (bits >= 8) { bits -= 8; raw.push((acc >> bits) & 0xff); acc &= (1 << bits) - 1 }
  }
  if (raw.length !== 35 || raw[34] !== 3) return false
  const buf = Buffer.from(raw)
  const want = createHash('sha3-256').update(Buffer.concat([Buffer.from('.onion checksum'), buf.subarray(0, 32), Buffer.from([3])])).digest().subarray(0, 2)
  return buf.subarray(32, 34).equals(want)
}

/**
 * Refuse an endpoint that must not be written on-chain: a malformed .onion name, a .invalid name,
 * localhost, or a loopback / private / link-local IPv4 or IPv6 address. Throws with the reason.
 * (A written record is permanent, so a bad one cannot be fixed afterwards.)
 * @param {string} endpoint
 */
export function assertRegistrableEndpoint (endpoint) {
  let url
  try { url = new URL(endpoint) } catch { throw new Error(`endpoint is not a valid URL: ${endpoint}`) }
  if (url.protocol !== 'ws:' && url.protocol !== 'wss:') throw new Error('endpoint must start with ws:// or wss://')
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '')
  if (host.endsWith('.onion')) {
    if (!isValidOnionV3Host(host)) throw new Error(`endpoint host is not a valid v3 onion address: ${host}`)
    return
  }
  if (host === 'localhost' || host.endsWith('.localhost') || host === 'invalid' || host.endsWith('.invalid')) {
    throw new Error(`endpoint host is not a public address: ${host}`)
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])]
    const bad = a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224
    if (bad) throw new Error(`endpoint is a loopback, private or reserved address: ${host}`)
  } else if (host.includes(':')) {
    if (host === '::' || host === '::1' || /^f[cd]/.test(host) || /^fe[89ab]/.test(host)) {
      throw new Error(`endpoint is a loopback or private address: ${host}`)
    }
  }
}

/**
 * Encode a bridge registration payload to CBOR bytes.
 *
 * @param {object} payload
 * @param {string} payload.endpoint - WSS endpoint (e.g. "wss://bridge.example.com:8333")
 * @param {Uint8Array} payload.pubkey - 33-byte compressed public key
 * @param {string[]} payload.capabilities - subset of VALID_CAPABILITIES
 * @param {string[]} payload.versions - supported protocol versions (e.g. ["1.0"])
 * @param {string} payload.network_version - current network version (e.g. "1.0")
 * @param {Uint8Array} payload.stake_txid - 32-byte stake bond transaction ID
 * @param {string[]} [payload.endpoints] - optional further endpoints (at most 4, each at most 128 bytes)
 * @param {string} payload.mesh_id - mesh identifier (e.g. "indelible")
 * @param {number} payload.timestamp - unix timestamp in seconds
 * @returns {Uint8Array} CBOR-encoded bytes
 */
export function encodeRegistration (payload) {
  const obj = { action: 'register', ...payload }
  validate(obj, REQUIRED_REGISTER_FIELDS)

  if (!(obj.pubkey instanceof Uint8Array) || obj.pubkey.length !== 33) {
    throw new Error('pubkey must be 33-byte Uint8Array')
  }
  if (!(obj.stake_txid instanceof Uint8Array) || obj.stake_txid.length !== 32) {
    throw new Error('stake_txid must be 32-byte Uint8Array')
  }
  if (!obj.endpoint.startsWith('ws://') && !obj.endpoint.startsWith('wss://')) {
    throw new Error('endpoint must start with ws:// or wss://')
  }
  assertRegistrableEndpoint(obj.endpoint)
  if (obj.endpoints === undefined) delete obj.endpoints
  if (obj.endpoints !== undefined) {
    // Optional list of further endpoints. Upstream decoders ignore unknown fields, so this is additive.
    if (!Array.isArray(obj.endpoints) || obj.endpoints.length > MAX_RECORD_ENDPOINTS) {
      throw new Error(`endpoints must be an array of at most ${MAX_RECORD_ENDPOINTS} strings`)
    }
    if (obj.endpoints.length === 0) {
      delete obj.endpoints
    } else {
      for (const ep of obj.endpoints) {
        if (typeof ep !== 'string' || Buffer.byteLength(ep) > MAX_RECORD_ENDPOINT_BYTES) {
          throw new Error(`each endpoints entry must be a string of at most ${MAX_RECORD_ENDPOINT_BYTES} bytes`)
        }
        assertRegistrableEndpoint(ep)
      }
    }
  }
  for (const cap of obj.capabilities) {
    if (!VALID_CAPABILITIES.includes(cap)) {
      throw new Error(`invalid capability: ${cap}`)
    }
  }

  return encode(obj)
}

/**
 * Encode a bridge deregistration payload to CBOR bytes.
 *
 * @param {object} payload
 * @param {Uint8Array} payload.pubkey - 33-byte compressed public key
 * @param {string} payload.reason - reason for deregistration (e.g. "shutdown")
 * @param {number} payload.timestamp - unix timestamp in seconds
 * @returns {Uint8Array} CBOR-encoded bytes
 */
export function encodeDeregistration (payload) {
  const obj = { action: 'deregister', ...payload }
  validate(obj, REQUIRED_DEREGISTER_FIELDS)

  if (!(obj.pubkey instanceof Uint8Array) || obj.pubkey.length !== 33) {
    throw new Error('pubkey must be 33-byte Uint8Array')
  }

  return encode(obj)
}

/**
 * Decode CBOR bytes back to a registration or deregistration payload.
 *
 * @param {Uint8Array} bytes - CBOR-encoded bytes
 * @returns {object} decoded payload with action field
 */
export function decodePayload (bytes) {
  const obj = decode(bytes)

  if (obj.action === 'register') {
    validate(obj, REQUIRED_REGISTER_FIELDS)
  } else if (obj.action === 'deregister') {
    validate(obj, REQUIRED_DEREGISTER_FIELDS)
  } else {
    throw new Error(`unknown action: ${obj.action}`)
  }

  return obj
}

/**
 * Extract protocol prefix and CBOR payload from an OP_RETURN locking script.
 * Handles the round-trip parsing issue where OP_RETURN causes the script parser
 * to lump everything after OP_RETURN into one data blob.
 *
 * Script format: OP_FALSE OP_RETURN <pushdata prefix> <pushdata cbor>
 *
 * @param {LockingScript} lockingScript
 * @returns {{ prefix: string, cborBytes: Uint8Array }}
 */
export function extractOpReturnData (lockingScript) {
  const hex = lockingScript.toHex()
  // Script starts with 006a (OP_FALSE OP_RETURN)
  // Then pushdata for prefix, then pushdata for CBOR payload
  let offset = 4 // skip 00 6a

  // Read prefix push
  const { data: prefixData, newOffset: afterPrefix } = readPushData(hex, offset)
  const prefix = Buffer.from(prefixData).toString('utf8')

  // Read CBOR push
  const { data: cborData } = readPushData(hex, afterPrefix)

  return { prefix, cborBytes: new Uint8Array(cborData) }
}

function readPushData (hex, offset) {
  const opByte = parseInt(hex.slice(offset, offset + 2), 16)
  offset += 2

  let dataLen
  if (opByte >= 1 && opByte <= 75) {
    dataLen = opByte
  } else if (opByte === 0x4c) { // OP_PUSHDATA1
    dataLen = parseInt(hex.slice(offset, offset + 2), 16)
    offset += 2
  } else if (opByte === 0x4d) { // OP_PUSHDATA2
    dataLen = parseInt(hex.slice(offset, offset + 2), 16) +
              parseInt(hex.slice(offset + 2, offset + 4), 16) * 256
    offset += 4
  } else {
    throw new Error(`unexpected opcode at offset ${offset - 2}: 0x${opByte.toString(16)}`)
  }

  const dataHex = hex.slice(offset, offset + dataLen * 2)
  const data = []
  for (let i = 0; i < dataHex.length; i += 2) {
    data.push(parseInt(dataHex.slice(i, i + 2), 16))
  }

  return { data, newOffset: offset + dataLen * 2 }
}

/** Protocol prefix for OP_RETURN identification */
export { PROTOCOL_PREFIX, VALID_CAPABILITIES, BEACON_ADDRESS, BEACON_SATOSHIS }

function validate (obj, requiredFields) {
  for (const field of requiredFields) {
    if (obj[field] === undefined || obj[field] === null) {
      throw new Error(`missing required field: ${field}`)
    }
  }
}
