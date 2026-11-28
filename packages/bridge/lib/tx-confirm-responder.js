/**
 * MeshConfirmResponder: answers `tx_confirm_request { txid }` from an authenticated mesh peer with
 * `tx_confirm_response { txid, height, blockHash, proof }`, but ONLY from a proof this bridge already holds
 * and verified itself (store record verified:true with a proof). Never fetches on demand; says nothing for an
 * unknown or unproven txid. Rate limited per peer. The requester re-verifies everything against its own headers.
 */
import { isValidProofShape } from './merkle-verify.js'

const HEX64 = /^[0-9a-f]{64}$/

export class MeshConfirmResponder {
  constructor (peerManager, store, o = {}) {
    this.peerManager = peerManager
    this.store = store
    this.maxPerWindow = o.maxPerWindow || 60
    this.windowMs = o.windowMs || 60000
    this._now = o.now || Date.now
    this._rate = new Map() // pubkeyHex -> { start, n }
    this.served = 0
    peerManager.on('peer:message', ({ pubkeyHex, message }) => {
      if (message && message.type === 'tx_confirm_request') this._onRequest(pubkeyHex, message).catch(() => {})
    })
    peerManager.on('peer:disconnect', ({ pubkeyHex }) => { this._rate.delete(pubkeyHex) })
  }

  _allow (pubkeyHex) {
    const now = this._now()
    let r = this._rate.get(pubkeyHex)
    if (!r || now - r.start >= this.windowMs) { r = { start: now, n: 0 }; this._rate.set(pubkeyHex, r) }
    r.n++
    return r.n <= this.maxPerWindow
  }

  async _onRequest (pubkeyHex, msg) {
    const conn = this.peerManager.peers.get(pubkeyHex)
    if (!conn || conn.authenticated !== true || conn.connected === false) return
    const txid = typeof msg.txid === 'string' ? msg.txid.toLowerCase() : ''
    if (!HEX64.test(txid)) return
    if (!this._allow(pubkeyHex)) return
    const rec = await this.store.getTxBlock(txid)
    if (!rec || rec.verified !== true || !isValidProofShape(rec.proof) || !Number.isInteger(rec.height) || !HEX64.test(rec.blockHash || '')) return
    this.served++
    try { conn.send({ type: 'tx_confirm_response', txid, height: rec.height, blockHash: rec.blockHash, proof: { nodes: rec.proof.nodes, index: rec.proof.index } }) } catch {}
  }
}
