import { randomBytes } from 'node:crypto'

/**
 * What a verified identity key may do. Three roles:
 *
 *   admin      everything the status secret opens today (register, deregister, fund, send, connect,
 *              publish-reachability, PATCH /x402, logs, scans, rebuilds, operator status, payments
 *              and sweep, job streams)
 *   read       operator /status, /logs, /rejected-txs, GET /payments
 *   broadcast  /broadcast, /api/broadcast, /v1/tx, /v1/txs without payment; /rejected-txs
 *
 * A route that is in neither list needs admin. An identity that is not on the allowlist is still a
 * verified identity: it gets no privilege, but it can pay by BRC-105.
 *
 * The allowlist is edited in the config file only: auth.allowlist = [{ identityKey, label, roles }].
 */

export const ROLES = ['admin', 'read', 'broadcast']
const HEX_PUB = /^0[23][0-9a-f]{64}$/

/** Routes that are open to a role besides admin. */
const ROLE_ROUTES = [
  { method: 'GET', test: (p) => p === '/status', roles: ['read'] },
  { method: 'GET', test: (p) => p === '/logs', roles: ['read'] },
  { method: 'GET', test: (p) => p === '/rejected-txs', roles: ['read', 'broadcast'] },
  { method: 'GET', test: (p) => p === '/payments', roles: ['read'] },
  { method: 'POST', test: (p) => p === '/broadcast' || p === '/api/broadcast' || p === '/v1/tx' || p === '/v1/txs', roles: ['broadcast'] }
]

/** Long-lived response routes. They cannot be one signed response, so they use a stream token. */
export function isStreamPath (path) {
  return path === '/logs' || path === '/rejected-txs' || path.startsWith('/jobs/')
}

/** @returns {string[]} the roles that open this route besides admin */
export function routeRoles (method, path) {
  for (const r of ROLE_ROUTES) if (r.method === method && r.test(path)) return r.roles
  return []
}

/**
 * Parse config.auth.allowlist. Entries that are not well formed are dropped (and reported).
 * @returns {{ map: Map<string, { label: string, roles: Set<string> }>, dropped: number }}
 */
export function parseAllowlist (list) {
  const map = new Map()
  let dropped = 0
  for (const e of Array.isArray(list) ? list : []) {
    const key = e && typeof e.identityKey === 'string' ? e.identityKey.trim().toLowerCase() : ''
    const roles = Array.isArray(e && e.roles) ? e.roles.filter(r => ROLES.includes(r)) : []
    if (!HEX_PUB.test(key) || roles.length === 0) { dropped++; continue }
    map.set(key, { label: typeof e.label === 'string' ? e.label.slice(0, 80) : '', roles: new Set(roles) })
  }
  return { map, dropped }
}

export class AuthPolicy {
  /** @param {object} config  the bridge config (config.auth is read on every call, so a config object edited in memory is seen) */
  constructor (config, { now = Date.now } = {}) {
    this.config = config
    this.now = now
    this._parsed = null
    this._parsedFrom = null
    this._lastSeen = new Map()
    this._tokens = new Map()
  }

  get _list () {
    const raw = this.config.auth && this.config.auth.allowlist
    if (this._parsedFrom !== raw) { this._parsed = parseAllowlist(raw); this._parsedFrom = raw }
    return this._parsed
  }

  entry (identityKey) { return this._list.map.get(String(identityKey).toLowerCase()) || null }

  /** May this verified identity do this? Admin covers everything. */
  allows (identityKey, method, path) {
    const e = this.entry(identityKey)
    if (!e) return false
    if (e.roles.has('admin')) return true
    return routeRoles(method, path).some(r => e.roles.has(r))
  }

  touch (identityKey) {
    if (this.entry(identityKey)) this._lastSeen.set(String(identityKey).toLowerCase(), this.now())
  }

  /** For operator /status: labels, roles and last seen, so a stolen key shows up. */
  summary () {
    const out = []
    for (const [key, e] of this._list.map) out.push({ identityKey: key, label: e.label, roles: [...e.roles], lastSeen: this._lastSeen.get(key) || null })
    return out
  }

  // ── stream tokens: single use, bound to identity and path, short lived ──

  issueStreamToken (identityKey, path) {
    if (!isStreamPath(path)) return null
    if (!this.allows(identityKey, 'GET', path)) return null
    const ttl = ((this.config.auth && this.config.auth.streamTokenTtlSec) || 60)
    const token = randomBytes(32).toString('hex')
    this._sweepTokens()
    if (this._tokens.size >= 1000) return null
    this._tokens.set(token, { identityKey: String(identityKey).toLowerCase(), path, expires: this.now() + ttl * 1000 })
    return { token, expiresIn: ttl }
  }

  /** Spend a token for this path. Returns the identity key, or null. A token is spent even when refused for another reason. */
  consumeStreamToken (token, path) {
    const t = this._tokens.get(token)
    if (!t) return null
    this._tokens.delete(token)
    if (t.expires < this.now()) return null
    if (t.path !== path) return null
    if (!this.allows(t.identityKey, 'GET', path)) return null // roles may have changed since
    return t.identityKey
  }

  _sweepTokens () {
    const now = this.now()
    for (const [k, t] of this._tokens) if (t.expires < now) this._tokens.delete(k)
  }
}
