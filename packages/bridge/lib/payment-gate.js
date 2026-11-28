import { normalizePath, matchRoute } from './x402-middleware.js'
import { schemesPresent, offerHeaders } from './payments-brc.js'

/**
 * The combined payment gate. It wraps the existing x402 gate (which is not edited) and adds
 * BRC-121 and BRC-105, with one price table (config.x402.endpoints) and one claim space
 * (u!<txid> in the store).
 *
 *   x-402-proof            -> the existing gate, unchanged
 *   the five BRC-121 hdrs  -> PaymentVerifier.verifyBrc121
 *   x-bsv-payment          -> PaymentVerifier.verifyBrc105 (needs a BRC-104 request)
 *   more than one          -> 400 ambiguous_payment
 *   none                   -> 402 with every enabled offer
 *
 * Grace: when the request is about a transaction (req._userTxid, set by the server for the
 * broadcast routes) and a payment for that txid on this route is younger than
 * payments.retryGraceSec (default 3600), the gate lets it through without a new payment, but only
 * when every txid of the retried submission (req._userTxids) was part of the paid one: a paid txid
 * must not carry other transactions in for free.
 *
 * Result: { ok: true, receipt?, brc?, headers?, grace? }
 *      or { ok: false, status, body, headers?, empty? }
 */

export const DEFAULT_GRACE_SEC = 3600

function buildRoutes (pricing) {
  const routes = []
  for (const [key, price] of Object.entries(pricing)) {
    if (!Number.isSafeInteger(price) || price < 0) throw new Error(`[payments] Invalid price for ${key}: must be a non-negative integer`)
    const i = key.indexOf(':')
    if (i === -1) throw new Error(`[payments] Invalid endpoint key ${key}: must be METHOD:/path`)
    const method = key.slice(0, i).toUpperCase()
    const pattern = key.slice(i + 1)
    if (!pattern.startsWith('/')) throw new Error(`[payments] Invalid endpoint pattern ${pattern}: must start with /`)
    routes.push({ method, pattern, parts: pattern.split('/'), key })
  }
  return routes
}

/**
 * @param {object} o
 * @param {object} o.config
 * @param {object} o.store
 * @param {Function|null} o.legacyGate  createPaymentGate(...) result, or null when x402.payTo is not set
 * @param {import('./payments-brc.js').PaymentVerifier} o.verifier
 * @param {string} o.identityKey
 * @param {boolean} o.brc121
 * @param {boolean} o.brc105
 */
export function createCombinedGate ({ config, store, legacyGate, verifier, identityKey, brc121, brc105, now = Date.now }) {
  const pricing = (config.x402 && config.x402.endpoints) || {}
  const routes = buildRoutes(pricing)
  const pay = config.payments || {}
  const legacyBody = pay.legacy402Body !== false
  const graceMs = (Number.isFinite(pay.retryGraceSec) && pay.retryGraceSec >= 0 ? pay.retryGraceSec : DEFAULT_GRACE_SEC) * 1000

  async function offer (req, { routeKey, price, status = 402, error = null, method, rawPath }) {
    const headers = offerHeaders({ identityKey, price, brc121 })
    if (brc105 && req._identityKey) {
      Object.assign(headers, offerHeaders({ identityKey, price, brc121: false, prefix: await verifier.newPrefix() }))
    }
    if (!legacyBody) {
      if (error) headers['x-bsv-payment-error'] = error
      return { ok: false, status, body: null, empty: true, headers }
    }
    if (error) return { ok: false, status, body: { error }, headers }
    // The offer body is byte for byte what the existing gate answers.
    if (legacyGate) {
      const r = await legacyGate(method, rawPath, { headers: {} })
      if (!r.ok && r.status === 402 && r.body) return { ok: false, status: 402, body: r.body, headers }
    }
    return { ok: false, status: 402, body: { x402Version: '1', error: 'payment_required', endpoint: routeKey, satoshis: price }, headers }
  }

  return async function checkPayment (method, rawPath, req) {
    method = method.toUpperCase()
    const path = normalizePath(rawPath)
    if (!path.startsWith('/')) return { ok: true }
    const routeKey = matchRoute(method, path, routes)
    if (!routeKey) return { ok: true }
    const price = pricing[routeKey] || 0
    if (price === 0) return { ok: true }

    const userTxid = req._userTxid || null
    if (userTxid && store && await store.hasPaidAttempt(routeKey, userTxid, graceMs, now(), req._userTxids || null)) {
      return { ok: true, grace: true }
    }

    const present = schemesPresent(req)
    if (present.length > 1) return { ok: false, status: 400, body: { error: 'ambiguous_payment' } }
    const ctx = { routeKey, price, userTxid, userTxids: req._userTxids || null, method, rawPath }

    if (present.length === 0) return offer(req, ctx)

    const scheme = present[0]
    if (scheme === 'x402') {
      if (!legacyGate) return offer(req, { ...ctx, error: 'x402_not_offered' })
      const r = await legacyGate(method, rawPath, req)
      if (r.ok && r.receipt && userTxid && store) {
        try { await store.putPaidAttempt(routeKey, userTxid, { scheme: 'x402', txids: req._userTxids || [userTxid] }) } catch (err) {
          console.error(`[payments] could not write the paid-attempt marker for ${userTxid}:`, err && err.message)
        }
      }
      return r
    }
    if (scheme === 'brc121') {
      if (!brc121) return offer(req, { ...ctx, error: 'brc121_not_offered' })
      const r = await verifier.verifyBrc121(req, ctx)
      return r.ok ? r : offer(req, { ...ctx, status: r.status, error: r.body.error })
    }
    if (!brc105) return offer(req, { ...ctx, error: 'brc105_not_offered' })
    const r = await verifier.verifyBrc105(req, ctx)
    if (r.ok) return r
    return offer(req, { ...ctx, status: r.status, error: r.body.error })
  }
}

/** Which BRC schemes are on. Both default on, wherever the bridge already charges. */
export function paymentSchemes (config) {
  const p = config.payments || {}
  return { brc121: p.brc121 !== false, brc105: p.brc105 !== false }
}
