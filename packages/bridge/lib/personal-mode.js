// g-192 Phase 2 V3 — Personal Bridge mode helpers
//
// Extracted from cli.js so tests can import without triggering the CLI switch.
// cli.js re-exports / imports these for runtime use.
//
// Precedence: CLI --personal flag > config.personal field > default false.
// applyModeDefaults() owns personal-mode defaults so PeerManager + StatusServer
// remain dumb executors. User-set values in config.json always win
// (hasOwnProperty check, not truthiness).
//
// R2 pack catch (txid 111f62fc19dc...): defaulting startGossipListener inside
// PeerManager via ?? true would have silently re-enabled gossip in --personal
// mode. Defaults live here; PeerManager treats the option as authoritative.

import { readFile, access, writeFile, rename, unlink } from 'node:fs/promises'
import { join } from 'node:path'
import { LEAF_PLACEHOLDER, resolveAdvertised, classifyEndpoint } from './endpoint-util.js'
import { isPublicEndpoint } from './ip-diversity.js'

export function parseFlags (argv) {
  const flags = { personal: false, force: false }
  for (const arg of argv) {
    if (arg === '--personal') flags.personal = true
    else if (arg === '--force') flags.force = true
  }
  return flags
}

export function applyModeDefaults (config, isPersonal) {
  if (!isPersonal) return config
  const result = { ...config }
  if (!Object.prototype.hasOwnProperty.call(config, 'statusBindAddress')) {
    result.statusBindAddress = '127.0.0.1'
  }
  if (!Object.prototype.hasOwnProperty.call(config, 'startGossipListener')) {
    result.startGossipListener = false
  }
  return result
}

// Leaf mode — an outbound-only bridge that advertises no endpoint.
// It dials mesh peers and BSV nodes but runs no inbound listener (mesh or P2P), does not look up or
// advertise its public IP to BSV peers, sends no gossip announce, and shows no endpoint in /status.
//
// The mesh hello must still carry an endpoint (peers reject a hello without one), so a leaf sends
// LEAF_ENDPOINT (see lib/endpoint-util.js for why ws://0.0.0.0:0 and not a .invalid name). Fork bridges
// refuse it in isPublicEndpoint, so it never enters their directory; an unmodified peer may store it
// and probe it once, and the probe fails at once on its own machine.
//
// On when config.leafMode === true. With leafMode unset, it is also on automatically when there is no
// usable endpoint (missing, the init template, or a loopback or private address). leafMode: false
// switches the automatic fallback off. config.endpoint is never modified (the status server can write
// config back to disk) and is still what `relay-bridge register` publishes.
export const LEAF_ENDPOINT = LEAF_PLACEHOLDER

export const INIT_TEMPLATE_ENDPOINTS = ['ws://your-bridge-ip:8333', 'wss://your-bridge.example.com:8333']

/** Whether an endpoint string is something a bridge could really be reached at. */
export function isUsableEndpoint (endpoint) {
  if (typeof endpoint !== 'string' || !endpoint) return false
  if (INIT_TEMPLATE_ENDPOINTS.includes(endpoint)) return false
  return isPublicEndpoint(endpoint)
}

export function resolveLeafMode (config, io) {
  const adv = resolveAdvertised(config, io)
  const hasUsable = [adv.endpoint, ...adv.endpoints].some(isUsableEndpoint)
  const explicit = config.leafMode === true
  const auto = config.leafMode === undefined && !hasUsable
  const leaf = explicit || auto
  const userSetListener = Object.prototype.hasOwnProperty.call(config, 'startGossipListener')
  const p2p = config.p2p || {}
  const onionOnly = !leaf && adv.endpoint !== null && classifyEndpoint(adv.endpoint).kind === 'onion' && !adv.endpoints.some(e => classifyEndpoint(e).kind === 'host')
  // An onion endpoint or a configured front means the point is to keep this machine's address out of
  // sight: BSV P2P inbound and the public-IP lookup default to off then (p2p.inbound / p2p.advertiseIp override).
  const bindLocal = onionOnly || leaf || config.allTor === true
  const trusted = Array.isArray(config.trustedInboundSources) ? config.trustedInboundSources : []
  const hidesOrigin = !leaf && ([adv.endpoint, ...adv.endpoints].some(e => e && classifyEndpoint(e).kind === 'onion') || trusted.length > 0)
  // An onion-only bridge that dials clearnet mesh peers directly shows this machine's address next to the
  // pubkey the onion serves. Refuse to start unless every dial goes through Tor (tor.dial "all" with tor.socks)
  // or the operator opts out explicitly (tor.allowClearDial: true), which starts with a loud warning.
  const tor = config.tor || {}
  const allDialsThroughTor = tor.dial === 'all' && typeof tor.socks === 'string' && tor.socks !== ''
  let startupError
  const securityWarnings = []
  if (onionOnly && !allDialsThroughTor) {
    if (tor.allowClearDial === true) {
      securityWarnings.push('tor.allowClearDial is on: this onion-only bridge dials clearnet mesh peers directly, so each of them sees this machine\'s IP address next to the same public key the onion serves. The onion no longer hides the origin.')
    } else {
      startupError = 'an onion-only bridge must send every dial through Tor: set tor.socks and tor.dial to "all". Otherwise clearnet mesh peers see this machine\'s IP address next to the key the onion serves. To accept that anyway, set tor.allowClearDial to true.'
    }
  }
  // A front (trustedInboundSources) or an onion next to a clearnet endpoint hides the origin the same way, and
  // direct dials show the home address next to the key the front serves. Not a start refusal (it would break
  // existing front setups); a loud warning unless every dial goes through Tor.
  if (hidesOrigin && !onionOnly && !allDialsThroughTor) {
    securityWarnings.push('this bridge hides its origin behind a front or an onion but dials mesh peers directly, so each of them sees this machine\'s IP address next to the same public key the front serves. Set tor.socks and tor.dial to "all" to send every dial through Tor.')
  }
  return {
    ...(startupError ? { startupError } : {}),
    securityWarnings,
    leaf,
    auto: auto && !explicit,
    hidesOrigin,
    // Listener addresses: an onion-only bridge listens on loopback unless config.host / statusBindAddress say otherwise.
    listenHost: config.host ?? (bindLocal ? '127.0.0.1' : '0.0.0.0'),
    statusBindAddress: config.statusBindAddress || (bindLocal ? '127.0.0.1' : '0.0.0.0'),
    advertisedEndpoint: leaf ? LEAF_ENDPOINT : adv.endpoint,
    advertisedEndpoints: leaf ? [] : adv.endpoints,
    statusEndpoint: leaf ? null : (adv.endpoint || null),
    onionOnly,
    warnings: adv.warnings,
    startGossipListener: leaf && !userSetListener ? false : config.startGossipListener,
    // BSV P2P: inbound listener off for a leaf and whenever an onion endpoint or a front is configured; p2p.inbound overrides.
    p2pInbound: !leaf && (typeof p2p.inbound === 'boolean' ? p2p.inbound : !hidesOrigin),
    // Forward transactions seen on BSV P2P to mesh peers. Off by default for an onion-only bridge (it lets a P2P peer
    // that sees our IP link it to the onion by timing a unique tx); p2p.relayToMesh overrides.
    p2pRelayToMesh: typeof p2p.relayToMesh === 'boolean' ? p2p.relayToMesh : !onionOnly,
    // Refuse an inbound hello without nonce and versions (it carries no proof of the key). On by default only for an
    // onion-only bridge; refuseLegacyHello overrides.
    refuseLegacyHello: config.allTor === true ? true : (typeof config.refuseLegacyHello === 'boolean' ? config.refuseLegacyHello : onionOnly), // allTor: a mesh voice must have passed the crypto handshake
    p2pListenPort: Number.isInteger(p2p.listenPort) && p2p.listenPort > 0 && p2p.listenPort < 65536 ? p2p.listenPort : 8333,
    // Look up our public address and advertise it to BSV peers. Off for a leaf and whenever an onion endpoint or a front is configured.
    lookupPublicIp: !leaf && (typeof p2p.advertiseIp === 'boolean' ? p2p.advertiseIp : !hidesOrigin),
    // POST /api/broadcast on the restricted listener: on by default, off by default for an onion-only bridge
    // (a submitted tx is the thing that can tie the onion to this machine). meshStatus.broadcast overrides.
    restrictedBroadcast: typeof (config.meshStatus || {}).broadcast === 'boolean' ? config.meshStatus.broadcast : !onionOnly,
    announce: !leaf
  }
}

export function warnOnModeMismatch (config, warnFn = console.warn) {
  if (config.personal === false && config.statusBindAddress === '127.0.0.1') {
    warnFn('[WARN] config.personal=false but statusBindAddress=127.0.0.1 — did you mean to set personal:true?')
  }
}

export async function isBridgeRunning (pidFile) {
  try {
    await access(pidFile)
  } catch {
    return false  // no pid file → assume stopped
  }
  let raw
  try {
    raw = await readFile(pidFile, 'utf8')
  } catch {
    return false  // unreadable → can't confirm running
  }
  const pid = parseInt(raw.trim(), 10)
  if (!Number.isInteger(pid) || pid <= 0) return false  // corrupt/stale
  // R2 pack minor catch: try/catch process.kill(pid, 0) — ESRCH means dead,
  // EPERM means alive-but-not-ours (still counts as running).
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    if (err && err.code === 'EPERM') return true  // exists, no permission
    return false  // ESRCH or other → not running
  }
}

export async function atomicWriteConfig (dir, config) {
  const finalPath = join(dir, 'config.json')
  const tmpPath = join(dir, `config.json.tmp.${process.pid}.${Date.now()}`)
  await writeFile(tmpPath, JSON.stringify(config, null, 2))
  // Diff-pack #3 (txid a325714069a0...): on rename failure (perms, cross-device,
  // disk full), clean up the orphan tmp file so the dir doesn't accumulate cruft.
  try {
    await rename(tmpPath, finalPath)
  } catch (err) {
    try { await unlink(tmpPath) } catch {}
    throw err
  }
}
