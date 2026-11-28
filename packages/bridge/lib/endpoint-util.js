import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

/**
 * Endpoint helpers: classify an advertised endpoint string, validate v3 onion names,
 * build the HTTP status base for a ws endpoint, order endpoints for dialing, and resolve
 * which endpoints this bridge advertises.
 *
 * Nothing here touches the network.
 */

/**
 * Placeholder a leaf bridge puts in its hello (peers reject an empty endpoint).
 *
 * ws://0.0.0.0:0 was chosen over ws://leaf.invalid:8333 because an unmodified peer that
 * tries it never sends a packet: it stores the string from a hello that passed the
 * non-empty check, may probe it once, and the probe fails at once with ECONNREFUSED on
 * the local machine (no DNS lookup, nothing on the wire). A .invalid name would be sent to
 * the peer's DNS resolver. Fork bridges refuse both forms in isPublicEndpoint.
 */
export const LEAF_PLACEHOLDER = 'ws://0.0.0.0:0'

const B32 = 'abcdefghijklmnopqrstuvwxyz234567'

function b32decode (s) {
  let bits = 0
  let acc = 0
  const out = []
  for (const ch of s) {
    const v = B32.indexOf(ch)
    if (v < 0) return null
    acc = (acc << 5) | v
    bits += 5
    if (bits >= 8) {
      bits -= 8
      out.push((acc >> bits) & 0xff)
      acc &= (1 << bits) - 1
    }
  }
  return Buffer.from(out)
}

/**
 * Whether a host name is a valid v3 onion address: 56 base32 characters, version byte 3,
 * SHA3-256 checksum matches, no subdomain labels. Case-insensitive.
 * @param {string} host
 * @returns {boolean}
 */
export function isValidOnionV3 (host) {
  if (typeof host !== 'string') return false
  const h = host.toLowerCase()
  if (!h.endsWith('.onion')) return false
  const label = h.slice(0, -'.onion'.length)
  if (label.length !== 56) return false
  const raw = b32decode(label)
  if (!raw || raw.length !== 35) return false
  const pk = raw.subarray(0, 32)
  const chk = raw.subarray(32, 34)
  if (raw[34] !== 3) return false
  const want = createHash('sha3-256').update(Buffer.concat([Buffer.from('.onion checksum'), pk, Buffer.from([3])])).digest().subarray(0, 2)
  return chk.equals(want)
}

/**
 * @param {string} endpoint
 * @returns {boolean} true if it is the leaf placeholder or any .invalid host
 */
export function isPlaceholder (endpoint) {
  if (endpoint === LEAF_PLACEHOLDER) return true
  try {
    const h = new URL(endpoint).hostname
    return h === 'invalid' || h.endsWith('.invalid')
  } catch { return false }
}

/**
 * Classify an endpoint string.
 * kind: 'invalid' (not a ws/wss URL), 'placeholder', 'onion' (valid v3),
 *       'onion-invalid' (a .onion host that is not a valid v3 address), 'host' (anything else)
 * @param {string} endpoint
 * @returns {{ kind: string, host: string|null, port: number|null }}
 */
export function classifyEndpoint (endpoint) {
  let url
  try { url = new URL(endpoint) } catch { return { kind: 'invalid', host: null, port: null } }
  if (url.protocol !== 'ws:' && url.protocol !== 'wss:') return { kind: 'invalid', host: null, port: null }
  const host = url.hostname
  const port = url.port ? Number(url.port) : (url.protocol === 'wss:' ? 443 : 80)
  if (isPlaceholder(endpoint)) return { kind: 'placeholder', host, port }
  if (host.endsWith('.onion')) return { kind: isValidOnionV3(host) ? 'onion' : 'onion-invalid', host, port }
  return { kind: 'host', host, port }
}

/**
 * HTTP base URL of the status/discover listener that goes with a mesh ws endpoint.
 * ws -> http, wss -> https; mesh port 8333 or 18333 -> 9333; any other port -> port + 1000.
 * An endpoint with no explicit port gets 9333.
 * @param {string} endpoint
 * @returns {string|null} e.g. 'http://host:9333', or null if not a ws/wss URL
 */
export function statusBaseFor (endpoint) {
  let url
  try { url = new URL(endpoint) } catch { return null }
  if (url.protocol !== 'ws:' && url.protocol !== 'wss:') return null
  const scheme = url.protocol === 'wss:' ? 'https' : 'http'
  const host = url.hostname.includes(':') ? `[${url.hostname.replace(/^\[|\]$/g, '')}]` : url.hostname
  let port = 9333
  if (url.port) {
    const p = Number(url.port)
    port = (p === 8333 || p === 18333) ? 9333 : p + 1000
  }
  if (port > 65535) return null
  return `${scheme}://${host}:${port}`
}

/**
 * Order a peer's endpoints for dialing. Placeholders and malformed endpoints are dropped;
 * an onion endpoint is kept only when Tor is available; with Tor and preferOnion the
 * onion comes first. Duplicates are removed, order otherwise preserved.
 * @param {string[]} endpoints
 * @param {{ hasTor?: boolean, preferOnion?: boolean }} [opts]
 * @returns {string[]}
 */
export function pickDialOrder (endpoints, opts = {}) {
  const hasTor = opts.hasTor === true
  const preferOnion = opts.preferOnion !== false
  const seen = new Set()
  const onions = []
  const others = []
  for (const ep of endpoints || []) {
    if (typeof ep !== 'string' || seen.has(ep)) continue
    seen.add(ep)
    const c = classifyEndpoint(ep)
    if (c.kind === 'onion') { if (hasTor) onions.push(ep) } else if (c.kind === 'host') others.push(ep)
  }
  return hasTor && preferOnion ? [...onions, ...others] : [...others, ...onions]
}

/** Cap on the extra endpoints carried in a record, hello or announce. */
export const MAX_ENDPOINTS = 4
export const MAX_ENDPOINT_BYTES = 128

/**
 * Keep only usable alternates: strings, ws/wss, at most MAX_ENDPOINT_BYTES, at most MAX_ENDPOINTS,
 * no placeholders, no malformed onion names, no duplicates of `primary`.
 * @param {unknown} list
 * @param {string} [primary]
 * @returns {string[]}
 */
export function sanitizeAlternates (list, primary) {
  if (!Array.isArray(list)) return []
  const out = []
  for (const ep of list) {
    if (typeof ep !== 'string' || ep === primary || out.includes(ep)) continue
    if (Buffer.byteLength(ep) > MAX_ENDPOINT_BYTES) continue
    const k = classifyEndpoint(ep).kind
    if (k !== 'onion' && k !== 'host') continue
    out.push(ep)
    if (out.length >= MAX_ENDPOINTS) break
  }
  return out
}

/**
 * Work out what this bridge advertises.
 *  - config.endpoint: the primary string every bridge understands.
 *  - config.endpoints: further endpoints (fork bridges only).
 *  - config.onion.hostnameFile: path to Tor's hostname file; fills an onion endpoint
 *    (port config.onion.port, default 8333).
 * Rule: a clearnet endpoint stays primary and the onion goes in the list; if there is only
 * an onion, the onion is primary.
 * @param {object} config
 * @param {{ readFile?: (p: string) => string }} [io]
 * @returns {{ endpoint: string|null, endpoints: string[], onionEndpoint: string|null, warnings: string[] }}
 */
export function resolveAdvertised (config, io = {}) {
  const readFile = io.readFile || ((p) => readFileSync(p, 'utf8'))
  const warnings = []
  let onionEndpoint = null
  const hf = config?.onion?.hostnameFile
  if (hf) {
    try {
      const host = readFile(hf).trim().toLowerCase()
      if (isValidOnionV3(host)) onionEndpoint = `ws://${host}:${config.onion.port || 8333}`
      else warnings.push('onion.hostnameFile does not hold a valid v3 onion address; ignored')
    } catch {
      warnings.push('onion.hostnameFile could not be read; no onion endpoint advertised')
    }
  }
  const primaryRaw = typeof config?.endpoint === 'string' ? config.endpoint : null
  const all = []
  for (const e of [primaryRaw, ...(Array.isArray(config?.endpoints) ? config.endpoints : []), onionEndpoint]) {
    if (typeof e === 'string' && e && !all.includes(e)) all.push(e)
  }
  const usable = all.filter(e => { const k = classifyEndpoint(e).kind; return k === 'host' || k === 'onion' })
  let endpoint = primaryRaw
  const primaryKind = primaryRaw ? classifyEndpoint(primaryRaw).kind : 'invalid'
  if (primaryKind !== 'host' && primaryKind !== 'onion') endpoint = usable.find(e => classifyEndpoint(e).kind === 'host') || usable[0] || primaryRaw
  const rest = sanitizeAlternates(usable, endpoint)
  return { endpoint: endpoint ?? null, endpoints: rest, onionEndpoint, warnings }
}
