/**
 * payingHttpClient: an @bsv/sdk HttpClient (the object the ARC class takes as `httpClient`) that can
 * pay a bridge's 402. The stock ARC class has no 402 handling. This one:
 *
 *   1. sends the request as given;
 *   2. on 402 with x-bsv-sats and x-bsv-server (BRC-121), builds a BRC-29 payment with your wallet,
 *      locked to a key derived for the bridge's identity key, and sends the request once more with
 *      x-bsv-beef, x-bsv-sender, x-bsv-nonce, x-bsv-time and x-bsv-vout;
 *   3. never retries a second time. If the bridge answers 402 again, that answer is returned.
 *
 * Use:  new ARC(bridgeUrl, { httpClient: payingHttpClient({ wallet }) })
 *
 * The wallet needs getPublicKey (identity key and BRC-29 derived key) and createAction. The payment
 * is made with `noSend: true`: the bridge broadcasts it, so the coins only move when the bridge
 * accepts the request. A wallet that cannot return the transaction without sending it must be
 * wrapped so that it returns the BEEF bytes in `tx`.
 *
 * Needs @bsv/sdk (a peer dependency).
 */

const BRC29 = [2, '3241645161d8']
const MAX_DEFAULT = 10000

let sdkPromise
function sdk () {
  if (!sdkPromise) sdkPromise = import('@bsv/sdk')
  return sdkPromise
}

/**
 * @param {object} o
 * @param {object} o.wallet  a BRC-100 style wallet: getPublicKey, createAction
 * @param {{ request: Function }} [o.baseClient]  the client to send with (default: global fetch)
 * @param {number} [o.maxSatoshis]  refuse to pay a price above this (default 10000)
 * @param {() => number} [o.now]
 */
export function payingHttpClient ({ wallet, baseClient = null, maxSatoshis = MAX_DEFAULT, now = Date.now } = {}) {
  if (!wallet) throw new Error('payingHttpClient needs a wallet')
  const base = baseClient || fetchClient()

  async function payment (url, sats, serverKey) {
    const { P2PKH, PublicKey, Random, Utils } = await sdk()
    const { publicKey: sender } = await wallet.getPublicKey({ identityKey: true })
    const nonce = Utils.toBase64(Random(24))
    const time = String(now())
    const suffix = Utils.toBase64(Utils.toArray(time, 'utf8'))
    const { publicKey: derived } = await wallet.getPublicKey({
      protocolID: BRC29,
      keyID: `${nonce} ${suffix}`,
      counterparty: serverKey
    })
    const lockingScript = new P2PKH().lock(PublicKey.fromString(derived).toAddress()).toHex()
    const { tx } = await wallet.createAction({
      description: `Payment for request to ${new URL(url).origin}`,
      outputs: [{
        satoshis: sats,
        lockingScript,
        outputDescription: 'bridge request payment',
        customInstructions: JSON.stringify({ derivationPrefix: nonce, derivationSuffix: suffix, payee: serverKey })
      }],
      options: { randomizeOutputs: false, noSend: true }
    })
    if (!tx) throw new Error('the wallet returned no transaction (it must return the BEEF for a noSend action)')
    return {
      'x-bsv-beef': Utils.toBase64(tx),
      'x-bsv-sender': sender,
      'x-bsv-nonce': nonce,
      'x-bsv-time': time,
      'x-bsv-vout': '0'
    }
  }

  return {
    async request (url, options = {}) {
      const first = await base.request(url, options)
      if (first.status !== 402) return first
      const h = first.headers || {}
      const get = (n) => (typeof h.get === 'function' ? h.get(n) : h[n])
      const sats = Number.parseInt(get('x-bsv-sats'), 10)
      const server = get('x-bsv-server')
      if (!Number.isSafeInteger(sats) || sats <= 0 || typeof server !== 'string' || !/^0[23][0-9a-fA-F]{64}$/.test(server)) return first
      if (sats > maxSatoshis) throw new Error(`bridge asks ${sats} satoshis, more than the ${maxSatoshis} this client allows`)
      const paid = await payment(url, sats, server)
      return base.request(url, { ...options, headers: { ...(options.headers || {}), ...paid } })
    }
  }
}

/** A fetch-based HttpClient with the same result shape the SDK's own one has. */
function fetchClient () {
  return {
    async request (url, options = {}) {
      const res = await globalThis.fetch(url, {
        method: options.method || 'GET',
        headers: options.headers,
        body: options.data === undefined || options.data === null ? undefined : (typeof options.data === 'string' ? options.data : JSON.stringify(options.data))
      })
      const text = await res.text()
      let data
      try { data = JSON.parse(text) } catch { data = text }
      return { ok: res.ok, status: res.status, statusText: res.statusText, data, headers: res.headers }
    }
  }
}
