/**
 * Registration reminder
 *
 * Unregistered bridges are rejected at handshake with `not_registered` and can
 * never join the mesh — which also means they can never receive gossip, since
 * gossip (`announce`/`getpeers`/`peers`) only flows over *established* peer
 * connections. The handshake rejection is therefore the ONLY channel we have to
 * tell such a node why it was turned away.
 *
 * This module builds an enriched — but wire-compatible — `not_registered` error
 * that carries actionable beacon-registration guidance, plus a small per-key
 * throttle so the rediscover → reject loop can't spam the wire or the logs.
 *
 * Wire compatibility: the payload is still `{ type: 'error', error: 'not_registered' }`.
 * Unpatched nodes read those two fields and ignore the extra guidance keys.
 */

export const REGISTRATION_NOTICE = Object.freeze({
  action: 'beacon_register',
  reason: 'This bridge is not registered on-chain, so federation peers reject its handshake.',
  hint: 'Broadcast your beacon registration with `relay-bridge register`, then reconnect. Until then you can only reach peers that have configured you as a trusted seed.'
})

/**
 * Build a wire-compatible enriched `not_registered` error.
 * @returns {{ type: 'error', error: 'not_registered', action: string, reason: string, hint: string }}
 */
export function buildNotRegisteredError () {
  return { type: 'error', error: 'not_registered', ...REGISTRATION_NOTICE }
}

export const DEFAULT_REMIND_INTERVAL_MS = 10 * 60 * 1000 // 10 minutes

/**
 * Per-key throttle. Returns true at most once per `intervalMs` for a given key,
 * recording the time on the caller-owned state map when it fires.
 *
 * @param {Map<string, number>} state — caller-owned throttle map (key → last fire ts)
 * @param {string} key
 * @param {number} [now]
 * @param {number} [intervalMs]
 * @returns {boolean}
 */
export function shouldRemind (state, key, now = Date.now(), intervalMs = DEFAULT_REMIND_INTERVAL_MS) {
  const last = state.get(key) || 0
  if (now - last < intervalMs) return false
  state.set(key, now)
  return true
}
