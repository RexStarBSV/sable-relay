/**
 * All-Tor mode: the bridge makes no direct connections.
 *
 *   allTor: true   implies p2p.enabled false (no BSV P2P client) and teranode.enabled false (no libp2p),
 *                  and refuses to start unless tor.socks is set and tor.dial is "all".
 *   p2p.enabled    false: the BSV P2P client is never built (no inbound, no outbound, no DNS seeds, no crawler).
 *                  Default true (today's behaviour).
 *
 * Headers then come from lib/header-source.js (mesh peers and an HTTP provider, both over Tor, every header
 * checked locally for proof of work and for its link to the stored chain).
 */

/**
 * Check the all-Tor related config fields. Throws a TypeError / Error with a plain explanation.
 * @param {object} config
 */
export function validateAllTor (config) {
  const has = (o, k) => o && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k)
  if (has(config, 'allTor') && typeof config.allTor !== 'boolean') {
    throw new TypeError(`config.allTor must be boolean (got ${typeof config.allTor})`)
  }
  if (has(config.p2p, 'enabled') && typeof config.p2p.enabled !== 'boolean') {
    throw new TypeError(`config.p2p.enabled must be boolean (got ${typeof config.p2p.enabled})`)
  }
  for (const k of ['minAgree', 'minAgreeWithProvider']) {
    if (has(config.headers, k) && !(Number.isInteger(config.headers[k]) && config.headers[k] >= 1 && config.headers[k] <= 5)) {
      throw new TypeError(`config.headers.${k} must be an integer from 1 to 5`)
    }
  }
  if (has(config.headers, 'providerBase') && !(typeof config.headers.providerBase === 'string' && /^https:\/\/[^/\s]+/.test(config.headers.providerBase))) {
    throw new TypeError('config.headers.providerBase must be an https URL (a header provider reached over http could be impersonated by any Tor exit)')
  }
  if (config.allTor === true) {
    const tor = config.tor || {}
    if (typeof tor.socks !== 'string' || tor.socks === '' || tor.dial !== 'all') {
      throw new Error('allTor is true, so every connection must go through Tor: set tor.socks (for example "127.0.0.1:9050") and tor.dial to "all". ' +
        'Without them the bridge would fall back to direct connections, which is exactly what allTor promises not to do.')
    }
    if (has(config.p2p, 'enabled') && config.p2p.enabled === true) {
      throw new Error('allTor is true but p2p.enabled is true: BSV P2P is a direct connection. Remove p2p.enabled or set it to false.')
    }
    if (has(config.teranode, 'enabled') && config.teranode.enabled === true) {
      throw new Error('allTor is true but teranode.enabled is true: Teranode libp2p is a direct connection. Remove teranode.enabled or set it to false.')
    }
  }
}

/** The resolved switches. Call after validateAllTor. */
export function resolveAllTor (config) {
  const allTor = config.allTor === true
  const p2pEnabled = allTor ? false : !(config.p2p && config.p2p.enabled === false)
  const teranodeEnabled = allTor ? false : !(config.teranode && config.teranode.enabled === false)
  return { allTor, p2pEnabled, teranodeEnabled }
}
