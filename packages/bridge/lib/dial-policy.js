import { classifyEndpoint, statusBaseFor, pickDialOrder } from './endpoint-util.js'
import { createTorTransport } from './socks-agent.js'
import { DialBackoff, LogOnce } from './dial-backoff.js'
import { isPublicEndpoint } from './ip-diversity.js'

// The real fetch, captured before anything can replace globalThis.fetch with the Tor-routed one.
const nativeFetch = globalThis.fetch

/**
 * Under tor.dial "all", make every plain fetch() in this process (the bridge's own code, the SDK, the
 * HTTP providers) go through the policy: non-local requests through Tor, local ones direct. With Tor off
 * or tor.dial not "all" this does nothing.
 */
export function installProviderFetch (policy) {
  if (policy.mode === 'all' && policy.hasTor) globalThis.fetch = (url, init) => policy.providerFetch(url, init)
}

/** Loopback, private and link-local hosts never go through Tor: they are this machine or its LAN. */
export function isLocalHost (hostname) {
  const h = String(hostname).replace(/^\[|\]$/g, '').toLowerCase()
  if (h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '::') return true
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h)
  // Unique-local and link-local prefixes are tests on an IPv6 LITERAL only: a host name such as fdroid.org is a public name.
  if (!m) return h.includes(':') && (h.startsWith('fc') || h.startsWith('fd') || h.startsWith('fe80'))
  const [a, b] = [Number(m[1]), Number(m[2])]
  return a === 10 || a === 127 || a === 0 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254)
}

/**
 * Dial policy: one place that decides how a mesh endpoint may be reached.
 *
 * Config (all optional, config.tor):
 *   socks       "host:port" of Tor's SOCKS5 port. Setting it enables onion dials.
 *   dial        "onion" (default when socks is set: only .onion goes through Tor),
 *               "all"   (every mesh dial and mesh HTTP read goes through Tor),
 *               "off"   (no Tor use, onion endpoints are skipped).
 *   preferOnion true (default): try a peer's onion endpoint first.
 *   isolate     true (default): separate Tor circuits per purpose.
 *
 * Fail closed: an onion endpoint is never handed to the OS resolver. With no Tor it is skipped.
 */
export function createDialPolicy (torCfg = {}, opts = {}) {
  const log = opts.log || (() => {})
  const backoff = opts.backoff || new DialBackoff()
  const logOnce = new LogOnce()
  const socks = torCfg.socks
  let mode = torCfg.dial ?? (socks ? 'onion' : 'off')
  if (!['onion', 'all', 'off'].includes(mode)) throw new Error(`tor.dial must be "onion", "all" or "off" (got ${JSON.stringify(mode)})`)
  if ((mode === 'onion' || mode === 'all') && !socks) {
    if (torCfg.dial === 'all') throw new Error('tor.dial is "all" but tor.socks is not set')
    mode = 'off'
  }
  const transport = socks && mode !== 'off' ? (opts.transport || createTorTransport({ socks, isolate: torCfg.isolate, timeoutMs: torCfg.timeoutMs })) : null
  const hasTor = transport !== null

  /** Whether a dial or read of this endpoint (or http URL) must go through Tor. */
  function usesTor (endpoint) {
    if (!hasTor) return false
    if (mode === 'all') return true
    try { return new URL(endpoint).hostname.endsWith('.onion') } catch { return false }
  }

  /** The agent to give to ws or http.request, or undefined for a direct connection. */
  function agentFor (endpoint, purpose = 'mesh') {
    return usesTor(endpoint) ? transport.agentFor(endpoint, purpose) : undefined
  }

  /**
   * Gate in front of every probe and dial. Call before spending a dial-budget token.
   * @returns {{ ok: boolean, reason?: string }}
   */
  function canDial (endpoint) {
    const c = classifyEndpoint(endpoint)
    if (c.kind === 'invalid' || c.kind === 'placeholder' || c.kind === 'onion-invalid') return { ok: false, reason: c.kind }
    if (c.kind === 'onion' && !hasTor) {
      if (logOnce.first('onion:' + endpoint)) log(`Skipping onion endpoint ${endpoint}: Tor is not configured (tor.socks)`)
      return { ok: false, reason: 'no-tor' }
    }
    if (backoff.shouldSkip(endpoint)) return { ok: false, reason: 'backoff' }
    return { ok: true }
  }

  /**
   * GET JSON-ish status over HTTP for a mesh endpoint, through Tor when the policy says so.
   * @param {string} endpoint ws/wss mesh endpoint
   * @param {string} path e.g. '/status'
   * @param {{ timeoutMs?: number, purpose?: string, trusted?: boolean }} [o] trusted: an operator-configured endpoint, exempt from the non-public-host refusal
   * @returns {Promise<{ ok: boolean, status: number, json: () => Promise<any>|any }|null>} null when skipped
   */
  async function httpGet (endpoint, path, o = {}) {
    const base = statusBaseFor(endpoint)
    if (!base) return null
    const url = base + path
    const c = classifyEndpoint(endpoint)
    // Placeholders, malformed names and non-public hosts are never fetched (a stored endpoint is peer-supplied).
    if (c.kind === 'invalid' || c.kind === 'placeholder' || c.kind === 'onion-invalid') return null
    // Exception: o.trusted is set for endpoints the operator configured (seeds), so LAN, regtest and private meshes keep discovery.
    if (c.kind === 'host' && o.trusted !== true && !isPublicEndpoint(endpoint)) return null
    if (c.kind === 'onion' && !hasTor) return null
    if (usesTor(endpoint)) return transport.torHttpGet(url, { timeoutMs: o.timeoutMs ?? 20000, purpose: o.purpose || 'http' })
    const res = await fetch(url, { signal: AbortSignal.timeout(o.timeoutMs ?? 5000) })
    return res
  }

  /**
   * fetch() for HTTP providers (block explorers, miner APIs, the crawler). Under tor.dial "all" every
   * non-local request goes through Tor; otherwise it is a plain fetch, as before.
   */
  function providerFetch (url, init) {
    if (hasTor) {
      let host = null
      try { host = new URL(String(url)).hostname } catch {}
      if (host !== null && (host.endsWith('.onion') || (mode === 'all' && !isLocalHost(host)))) return transport.torFetch(url, init)
    }
    return nativeFetch(url, init)
  }

  /** fetch() that always goes through Tor and fails when there is no Tor (origin-hiding requests). */
  function torOnlyFetch (url, init) {
    if (!hasTor) return Promise.reject(new Error('no Tor route configured (tor.socks)'))
    return transport.torFetch(url, init)
  }

  /**
   * Probe an endpoint once, honouring the gate and the failure cache.
   * @param {string} endpoint
   * @param {(endpoint: string, timeoutMs: number, opts: object) => Promise<boolean>} probeFn
   * @returns {Promise<{ ok: boolean, skipped?: string, firstFailure?: boolean, retryInMs?: number }>}
   */
  async function probe (endpoint, probeFn) {
    const gate = canDial(endpoint)
    if (!gate.ok) return { ok: false, skipped: gate.reason }
    const reachable = await probeFn(endpoint, 5000, { agent: agentFor(endpoint, 'probe') })
    if (reachable) {
      backoff.recordSuccess(endpoint)
      return { ok: true }
    }
    const retryInMs = backoff.recordFailure(endpoint)
    return { ok: false, firstFailure: backoff.failures(endpoint) === 1, retryInMs }
  }

  /**
   * Pick the first reachable endpoint of a peer that may have several (primary + alternates).
   * Order: onion first with Tor and preferOnion, clearnet only without Tor. Each candidate goes
   * through the same gates: public, diversity, canDial, budget token, probe.
   *
   * @param {string} endpoint primary
   * @param {string[]} alternates further endpoints (only from verified sources)
   * @param {object} hooks
   * @param {(ep: string) => boolean} hooks.isPublic
   * @param {(ep: string) => { allowed: boolean, reason?: string }} [hooks.diversity]
   * @param {() => boolean} [hooks.takeBudget]
   * @param {Function} hooks.probeFn
   * @param {(ep: string, why: string) => void} [hooks.onSkip]
   * @returns {Promise<{ endpoint?: string, endpoints?: string[], deferred?: boolean, failed?: Array<{endpoint: string, firstFailure: boolean, retryInMs: number}> }>}
   */
  async function selectReachable (endpoint, alternates, hooks) {
    let order = pickDialOrder([endpoint, ...(alternates || [])], { hasTor, preferOnion: torCfg.preferOnion !== false })
    if (order.length === 0) order = [endpoint]
    const failed = []
    for (const ep of order) {
      if (!hooks.isPublic(ep)) { hooks.onSkip?.(ep, 'non-public'); continue }
      const d = hooks.diversity ? hooks.diversity(ep) : { allowed: true }
      if (!d.allowed) { hooks.onSkip?.(ep, `diversity: ${d.reason}`); continue }
      if (!canDial(ep).ok) continue
      if (hooks.takeBudget && !hooks.takeBudget()) return { deferred: true, failed }
      const r = await probe(ep, hooks.probeFn)
      if (r.ok) return { endpoint: ep, endpoints: order.filter(x => x !== ep), failed }
      failed.push({ endpoint: ep, firstFailure: r.firstFailure === true, retryInMs: r.retryInMs })
    }
    return { failed }
  }

  return {
    mode,
    probe,
    selectReachable,
    hasTor,
    preferOnion: torCfg.preferOnion !== false,
    backoff,
    transport,
    usesTor,
    agentFor,
    canDial,
    httpGet,
    providerFetch,
    torOnlyFetch,
    status: async () => ({
      configured: hasTor,
      dial: mode,
      reachable: hasTor ? await transport.checkReachable() : false
    })
  }
}
