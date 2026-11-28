import { isValidOnionV3, classifyEndpoint } from './endpoint-util.js'

/**
 * IP Diversity — enforces minimum /16 subnet diversity among peers.
 *
 * Prevents all connections from clustering in the same datacenter
 * by tracking the /16 prefix (first two octets) of each peer's IP.
 *
 * Rules:
 *   - Once we have 3+ peers, at least 3 different /16 subnets must be present
 *   - A new connection is rejected if it would reduce subnet count below the minimum
 *   - Non-IP hostnames are always allowed (can't determine subnet)
 */

/**
 * Extract the /16 subnet prefix from a WebSocket endpoint URL.
 *
 * @param {string} endpoint — ws:// or wss:// URL
 * @returns {string|null} First two octets (e.g. '144.202') or null if not an IP
 */
export function extractSubnet (endpoint) {
  try {
    const url = new URL(endpoint)
    const host = url.hostname

    // Check if host is an IPv4 address
    const parts = host.split('.')
    if (parts.length !== 4) return null
    if (!parts.every(p => /^\d{1,3}$/.test(p) && Number(p) <= 255)) return null

    return `${parts[0]}.${parts[1]}`
  } catch {
    return null
  }
}

/**
 * Count unique /16 subnets in a set of endpoints.
 *
 * @param {string[]} endpoints — array of ws:// or wss:// URLs
 * @returns {Set<string>} Set of unique /16 subnet prefixes
 */
export function getSubnets (endpoints) {
  const subnets = new Set()
  for (const ep of endpoints) {
    const subnet = extractSubnet(ep)
    if (subnet) subnets.add(subnet)
  }
  return subnets
}

/**
 * Check if connecting to a candidate endpoint would maintain IP diversity.
 *
 * @param {string[]} connectedEndpoints — endpoints of currently connected peers
 * @param {string} candidateEndpoint — endpoint of peer we want to connect to
 * @param {number} [minSubnets=3] — minimum number of unique /16 subnets required
 * @returns {{ allowed: boolean, reason?: string }}
 */
export function checkIpDiversity (connectedEndpoints, candidateEndpoint, minSubnets = 3) {
  const candidateSubnet = extractSubnet(candidateEndpoint)

  // Non-IP endpoints are always allowed (hostname-based — can't determine subnet)
  if (!candidateSubnet) {
    return { allowed: true }
  }

  // If we don't have enough peers yet, always allow
  if (connectedEndpoints.length < minSubnets) {
    return { allowed: true }
  }

  // Get current subnet distribution
  const currentSubnets = getSubnets(connectedEndpoints)

  // If candidate is in a subnet we already have, check if we'd still meet minimum
  if (currentSubnets.has(candidateSubnet)) {
    // Already have this subnet — only block if we're at exactly minSubnets
    // and too many peers are in this subnet (>50% of connections)
    const sameSubnetCount = connectedEndpoints.filter(ep => extractSubnet(ep) === candidateSubnet).length
    const totalAfter = connectedEndpoints.length + 1
    if (sameSubnetCount + 1 > Math.floor(totalAfter / 2) && currentSubnets.size <= minSubnets) {
      return { allowed: false, reason: `subnet ${candidateSubnet}.x.x already has ${sameSubnetCount}/${connectedEndpoints.length} peers` }
    }
    return { allowed: true }
  }

  // New subnet — always good for diversity
  return { allowed: true }
}

// ---------------------------------------------------------------------------
// ASN / hosting-provider diversity
// ---------------------------------------------------------------------------
// /16 diversity stops same-datacenter clustering but not same-PROVIDER clustering across
// regions (e.g. many AWS peers in different /16s share a correlated-failure / single-operator
// risk). This adds a coarse provider classifier from a seed CIDR table — best-effort, not a
// full BGP/ASN dataset. Misclassification only affects the anti-clustering *preference*, never
// correctness; unknown IPs are always allowed. Extend via env PEER_ASN_RANGES="cidr=Label,...".

const PROVIDER_RANGES = [
  ['AWS', ['52.0.0.0/11', '54.144.0.0/12', '3.0.0.0/9', '18.128.0.0/9', '13.32.0.0/12']],
  ['GCP', ['34.0.0.0/9', '35.184.0.0/13', '104.196.0.0/14']],
  ['Azure', ['20.0.0.0/8', '40.64.0.0/10', '13.64.0.0/11']],
  ['OVH', ['51.68.0.0/14', '51.75.0.0/16', '54.36.0.0/14', '141.94.0.0/15', '57.128.0.0/10']],
  ['Hetzner', ['5.9.0.0/16', '88.198.0.0/16', '116.202.0.0/15', '135.181.0.0/16', '65.108.0.0/15', '167.235.0.0/16']],
  ['DigitalOcean', ['104.131.0.0/16', '159.65.0.0/16', '165.227.0.0/16', '138.197.0.0/16', '146.190.0.0/15']],
  ['Linode', ['45.33.0.0/16', '139.144.0.0/16', '172.104.0.0/15', '45.79.0.0/16']],
  ['Vultr', ['45.32.0.0/16', '108.61.0.0/16', '149.28.0.0/16', '45.76.0.0/16']],
  ['Contabo', ['144.91.0.0/16', '161.97.0.0/16', '167.86.0.0/16', '173.249.0.0/16', '62.171.128.0/17']]
]

// Operator-supplied extra ranges: PEER_ASN_RANGES="51.89.0.0/16=OVH,1.2.3.0/24=MyDC"
const EXTRA_RANGES = (() => {
  const out = []
  const raw = (typeof process !== 'undefined' && process.env && process.env.PEER_ASN_RANGES) || ''
  for (const entry of raw.split(',').map(s => s.trim()).filter(Boolean)) {
    const [cidr, label] = entry.split('=').map(s => s && s.trim())
    if (cidr && label) out.push([label, [cidr]])
  }
  return out
})()

// Inclusion-first diversity: we want to accept as many nodes as possible, and only prevent an
// extreme single-provider monoculture once the mesh is already healthy.
//   - DEFAULT_MAX_PROVIDER_SHARE (0.6): a provider may hold up to 60% of peers before we cap.
//   - DEFAULT_MIN_PEERS_FOR_CAP (8): below this many peers, accept everyone (don't gate growth).
// Both override-able: PEER_MAX_PROVIDER_SHARE, PEER_MIN_PEERS_FOR_PROVIDER_CAP.
const DEFAULT_MAX_PROVIDER_SHARE = (() => {
  const v = Number((typeof process !== 'undefined' && process.env && process.env.PEER_MAX_PROVIDER_SHARE) || '')
  return (Number.isFinite(v) && v > 0 && v <= 1) ? v : 0.6
})()
const DEFAULT_MIN_PEERS_FOR_CAP = (() => {
  const raw = (typeof process !== 'undefined' && process.env && process.env.PEER_MIN_PEERS_FOR_PROVIDER_CAP)
  const v = Number(raw)
  return (raw && Number.isInteger(v) && v >= 0) ? v : 8 // Number('')===0, so guard on raw presence
})()

function ipToInt (ip) {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let n = 0
  for (const p of parts) {
    const o = Number(p)
    if (!Number.isInteger(o) || o < 0 || o > 255) return null
    n = (n * 256) + o
  }
  return n >>> 0
}

function inCidr (ipInt, cidr) {
  const [base, bitsStr] = cidr.split('/')
  const bits = Number(bitsStr)
  const baseInt = ipToInt(base)
  if (baseInt === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false
  if (bits === 0) return true
  const mask = (0xffffffff << (32 - bits)) >>> 0
  return (ipInt & mask) === (baseInt & mask)
}

/**
 * Classify an endpoint's hosting provider from the seed CIDR table.
 * @param {string} endpoint — ws:// or wss:// URL
 * @returns {string|null} provider label, or null if unknown / non-IP
 */
export function getProvider (endpoint) {
  try {
    const host = new URL(endpoint).hostname
    const ipInt = ipToInt(host)
    if (ipInt === null) return null
    for (const [label, ranges] of [...EXTRA_RANGES, ...PROVIDER_RANGES]) {
      for (const cidr of ranges) if (inCidr(ipInt, cidr)) return label
    }
    return null
  } catch {
    return null
  }
}

/**
 * Combined peer diversity: /16 subnet rule AND hosting-provider anti-clustering.
 *
 * @param {string[]} connectedEndpoints
 * @param {string} candidateEndpoint
 * @param {object} [opts]
 * @param {number} [opts.minSubnets=3]
 * @param {number} [opts.maxProviderShare=0.5] — block if one provider would exceed this share
 * @returns {{ allowed: boolean, reason?: string }}
 */
export function checkPeerDiversity (connectedEndpoints, candidateEndpoint, opts = {}) {
  const minSubnets = opts.minSubnets ?? 3
  const subnet = checkIpDiversity(connectedEndpoints, candidateEndpoint, minSubnets)
  if (!subnet.allowed) return subnet

  const total = connectedEndpoints.length

  // Onion peers have no subnet and no provider. Soft cap so free onion addresses cannot fill
  // every slot: once the mesh is big enough, at most onionPeerShare (default 0.5) of peers.
  if (classifyEndpoint(candidateEndpoint).kind === 'onion') {
    const minForOnionCap = opts.minPeersForProviderCap ?? DEFAULT_MIN_PEERS_FOR_CAP
    if (total < minForOnionCap) return { allowed: true }
    const share = opts.onionPeerShare ?? 0.5
    const onions = connectedEndpoints.filter(ep => classifyEndpoint(ep).kind === 'onion').length
    if ((onions + 1) > Math.floor((total + 1) * share)) {
      return { allowed: false, reason: `onion peers would exceed ${Math.round(share * 100)}% of peers (${onions + 1}/${total + 1})` }
    }
    return { allowed: true }
  }

  const prov = getProvider(candidateEndpoint)
  if (!prov) return { allowed: true } // unknown provider or non-IP — allow
  // Inclusion-first: accept everyone until the mesh is healthy enough to afford diversity gating.
  const minForCap = opts.minPeersForProviderCap ?? DEFAULT_MIN_PEERS_FOR_CAP
  if (total < minForCap) return { allowed: true }

  const maxShare = opts.maxProviderShare ?? DEFAULT_MAX_PROVIDER_SHARE
  const sameProvider = connectedEndpoints.filter(ep => getProvider(ep) === prov).length
  if ((sameProvider + 1) > Math.floor((total + 1) * maxShare)) {
    return { allowed: false, reason: `provider ${prov} would exceed ${Math.round(maxShare * 100)}% of peers (${sameProvider + 1}/${total + 1})` }
  }
  return { allowed: true }
}

/**
 * Whether an endpoint is a public, dialable ws/wss URL — rejects non-ws schemes and
 * loopback / private / link-local / reserved IPv4. Used to filter peer-supplied (PEX/gossip)
 * endpoints before probing or dialing, preventing a peer from inducing dials to internal
 * services (SSRF). Non-IP hostnames are allowed (resolved by DNS at dial time; can't classify),
 * except obvious localhost names.
 *
 * @param {string} endpoint
 * @returns {boolean}
 */
/**
 * Expand an IPv6 literal (no brackets) to eight 16-bit groups, or null when it is not one.
 * Accepts "::" compression and a trailing dotted IPv4.
 */
function parseIPv6 (h) {
  if (typeof h !== 'string' || !h.includes(':')) return null
  let s = h.split('%')[0]
  const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s)
  if (v4) {
    const n = ipToInt(v4[1])
    if (n === null) return null
    s = s.slice(0, -v4[1].length) + ((n >>> 16).toString(16)) + ':' + ((n & 0xffff).toString(16))
  }
  const halves = s.split('::')
  if (halves.length > 2) return null
  const head = halves[0] === '' ? [] : halves[0].split(':')
  const tail = halves.length === 2 ? (halves[1] === '' ? [] : halves[1].split(':')) : []
  if (halves.length === 1 && head.length !== 8) return null
  const fill = 8 - head.length - tail.length
  if (halves.length === 2 && fill < 1) return null
  const groups = [...head, ...Array(halves.length === 2 ? fill : 0).fill('0'), ...tail]
  if (groups.length !== 8) return null
  const out = []
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null
    out.push(parseInt(g, 16))
  }
  return out
}

const RESERVED_V4 = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
  '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16',
  '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4'
]

function reservedV4 (ipInt) {
  for (const cidr of RESERVED_V4) if (inCidr(ipInt, cidr)) return true
  return false
}

/**
 * Whether an IPv6 literal is loopback, unspecified, unique-local (fc00::/7), link-local (fe80::/10),
 * multicast, documentation (2001:db8::/32), or maps/embeds a reserved IPv4 (::ffff:a.b.c.d, ::a.b.c.d,
 * 64:ff9b::/96). Returns null when the string is not an IPv6 literal.
 * @param {string} host with or without brackets
 */
export function isReservedIPv6 (host) {
  const g = parseIPv6(String(host).replace(/^\[|\]$/g, ''))
  if (!g) return null
  const v4 = ((g[6] << 16) | g[7]) >>> 0
  const first5Zero = g.slice(0, 5).every(x => x === 0)
  if (g.every(x => x === 0)) return true // ::
  if (first5Zero && g[5] === 0xffff) return reservedV4(v4) // ::ffff:a.b.c.d
  if (first5Zero && g[5] === 0) return true // ::1, ::a.b.c.d (deprecated compatible form)
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every(x => x === 0)) return reservedV4(v4) // NAT64
  if ((g[0] & 0xfe00) === 0xfc00) return true // fc00::/7
  if ((g[0] & 0xffc0) === 0xfe80) return true // fe80::/10
  if ((g[0] & 0xffc0) === 0xfec0) return true // fec0::/10 (site-local, deprecated)
  if (g[0] === 0x100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true // 100::/64 discard
  if (g[0] === 0x2002) return reservedV4(((g[1] << 16) | g[2]) >>> 0) // 6to4: the embedded IPv4
  if (g.slice(0, 4).every(x => x === 0) && g[4] === 0xffff && g[5] === 0) return reservedV4(v4) // ::ffff:0:a.b.c.d (SIIT)
  if ((g[0] & 0xff00) === 0xff00) return true // multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true // documentation
  return false
}

export function isPublicEndpoint (endpoint) {
  let url
  try { url = new URL(endpoint) } catch { return false }
  if (url.protocol !== 'ws:' && url.protocol !== 'wss:') return false
  const host = url.hostname
  const ipInt = ipToInt(host)
  const v6 = isReservedIPv6(host)
  if (v6 !== null) return !v6
  if (ipInt === null) {
    // A .onion host must be a valid v3 address (a v2 or malformed name is refused). A valid one is
    // admitted even when this bridge has no Tor, so it can be passed to peers that do.
    if (host.endsWith('.onion')) return isValidOnionV3(host)
    // .invalid never resolves (the leaf placeholder form); keep it out of every directory.
    if (host === 'invalid' || host.endsWith('.invalid')) return false
    if (host === 'localhost' || host.endsWith('.localhost') || host === '0.0.0.0') return false
    return true // real hostname — resolved at dial time
  }
  if (reservedV4(ipInt)) return false
  return true
}
