/**
 * BridgeChainTracker — a ChainTracker (the @bsv/sdk interface) backed by a bridge's
 * validated header chain.
 *
 * Unlike the stock BlockHeadersService client, it tells "the root is wrong" apart from
 * "this bridge does not know that height": the second case throws (or asks the optional
 * fallback tracker), so a missing header is never mistaken for a bad proof.
 */
export class BridgeChainTracker {
  /**
   * @param {string} baseUrl
   * @param {object} [opts]
   * @param {typeof fetch} [opts.fetch]
   * @param {{ isValidRootForHeight: Function, currentHeight?: Function }} [opts.fallback]
   */
  constructor (baseUrl, { fetch = globalThis.fetch, fallback = null } = {}) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '')
    this._fetch = fetch
    this._fallback = fallback
  }

  async isValidRootForHeight (root, height) {
    const res = await this._fetch(`${this.baseUrl}/api/v1/chain/merkleroot/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify([{ blockHeight: height, merkleRoot: root }])
    })
    if (!res.ok) throw new Error(`bridge chain tracker answered ${res.status}`)
    const data = await res.json()
    const state = data?.confirmations?.[0]?.confirmation
    if (state === 'CONFIRMED') return true
    if (state === 'INVALID') return false
    if (this._fallback) return this._fallback.isValidRootForHeight(root, height)
    const err = new Error(`bridge has no validated header at height ${height}`)
    err.code = 'UNKNOWN_HEIGHT'
    throw err
  }

  async currentHeight () {
    const res = await this._fetch(`${this.baseUrl}/api/v1/chain/tip/longest`, { headers: { Accept: 'application/json' } })
    if (res.ok) {
      const data = await res.json()
      if (typeof data?.height === 'number') return data.height
    }
    if (this._fallback && this._fallback.currentHeight) return this._fallback.currentHeight()
    throw new Error(`bridge chain tracker has no tip (status ${res.status})`)
  }
}
