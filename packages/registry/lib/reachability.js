import { Transaction, P2PKH, PrivateKey, SatoshisPerKilobyte, LockingScript, OP } from '@bsv/sdk'
import { createHash } from 'node:crypto'

/**
 * Reachability-manifest publishing — the producer side of the companion wallet reachability publisher.
 *
 * A signed manifest token (base64url(payload).der-sig, minted by the companion wallet with the ISSUER key) is written
 * on chain so clients discover a service after a registry serverHold. Two OP_RETURN outputs:
 *
 *   carrier:  OP_FALSE OP_RETURN "TKRM1" <token>       (the ~750B token → PUSHDATA2 automatically)
 *   marker:   OP_FALSE OP_RETURN "TKRMREG1"            (constant — one script-hash query finds every one)
 *
 * These bytes are BYTE-IDENTICAL to the companion wallet reachability publisher (RM_TAG/RM_REG_TAG, _push), so
 * the companion wallet reachability reader / parse_manifest_carrier read them and the marker script-hash
 * matches registry_marker_script_hash(). The mesh node funds/signs/broadcasts with its OWN key; the
 * manifest is signed by the pinned issuer key elsewhere (issuer key ≠ funding key).
 */

export const RM_TAG = 'TKRM1' // reachability-manifest carrier tag
export const RM_REG_TAG = 'TKRMREG1' // constant reachability discovery marker

// Minimal push encoder — identical bytes to the companion wallet `_push` and registration.js `pushDataChunk`
// (raw length < 0x4c; else PUSHDATA1/2/4 with a little-endian length).
function pushDataChunk (data) {
  const len = data.length
  let op
  if (len < OP.OP_PUSHDATA1) op = len
  else if (len <= 0xff) op = OP.OP_PUSHDATA1
  else if (len <= 0xffff) op = OP.OP_PUSHDATA2
  else op = OP.OP_PUSHDATA4
  return { op, data }
}

function opReturnScript (...chunks) {
  return new LockingScript([{ op: OP.OP_FALSE }, { op: OP.OP_RETURN }, ...chunks])
}

/** OP_FALSE OP_RETURN "TKRM1" <token>. */
export function manifestCarrierScript (token) {
  return opReturnScript(
    pushDataChunk(Array.from(Buffer.from(RM_TAG, 'utf8'))),
    pushDataChunk(Array.from(Buffer.from(token, 'ascii')))
  )
}

/** OP_FALSE OP_RETURN "TKRMREG1" — the constant discovery marker. */
export function registryMarkerScript () {
  return opReturnScript(pushDataChunk(Array.from(Buffer.from(RM_REG_TAG, 'utf8'))))
}

/** ElectrumX-convention script hash (sha256, reversed hex) — the client's discovery lookup key. */
export function registryMarkerScriptHash () {
  const bytes = Buffer.from(registryMarkerScript().toBinary())
  return Buffer.from(createHash('sha256').update(bytes).digest()).reverse().toString('hex')
}

/**
 * Build (but do NOT broadcast) a reachability-publish tx: the TKRM1 carrier + TKRMREG1 marker (both
 * 0-sat) funded from `utxos`, change back to the operator. Mirrors buildRegistrationTx; the caller
 * broadcasts via BSVNodeClient.pushTx.
 *
 * @param {object} opts
 * @param {string} opts.wif  - funding/operator WIF (NOT the issuer key)
 * @param {Array<{tx_hash:string, tx_pos:number, value:number, rawHex:string}>} opts.utxos
 * @param {string} opts.token - the signed manifest token "<base64url-payload>.<der-sig-hex>"
 * @returns {Promise<{txHex:string, txid:string}>}
 */
export async function buildReachabilityTx ({ wif, utxos, token }) {
  if (!token || typeof token !== 'string' || !token.includes('.')) {
    throw new Error('reachability token must be a non-empty "<payload>.<sig>" string')
  }
  if (!utxos || !utxos.length) throw new Error('no UTXOs to fund the reachability publish')

  const privateKey = PrivateKey.fromWif(wif)
  const address = privateKey.toPublicKey().toAddress()
  const p2pkh = new P2PKH()
  const lockingScript = p2pkh.lock(address)

  const tx = new Transaction()
  for (const utxo of utxos) {
    const sourceTransaction = Transaction.fromHex(utxo.rawHex)
    tx.addInput({
      sourceTransaction,
      sourceOutputIndex: utxo.tx_pos,
      unlockingScriptTemplate: p2pkh.unlock(privateKey, 'all', false, utxo.value, lockingScript)
    })
  }

  tx.addOutput({ lockingScript: manifestCarrierScript(token), satoshis: 0 })
  tx.addOutput({ lockingScript: registryMarkerScript(), satoshis: 0 })
  tx.addOutput({ lockingScript: p2pkh.lock(address), change: true })

  await tx.fee(new SatoshisPerKilobyte(1000))
  await tx.sign()

  return { txHex: tx.toHex(), txid: tx.id('hex') }
}

// ── served token store (so a client can fetch this node's published manifests over GET /reachability) ──
// The node remembers the tokens it published and serves them back; clients still VERIFY every token
// against the pinned issuer key (an untrusted transport can hide a token, never forge one), so this is a
// convenience source, not a trust boundary. A single issuer publishing via its own node is the model.

export const REACHABILITY_TOKENS_META = 'reachability.tokens'
const MAX_STORED = 50

/** Append a published token to the store's reachability list (dedup by token, cap MAX_STORED). `store`
 *  needs getMeta(key, default)/putMeta(key, value). Pass `ts` for determinism in tests. */
export async function recordPublishedToken (store, token, txid, ts) {
  const list = (await store.getMeta(REACHABILITY_TOKENS_META, [])) || []
  const filtered = list.filter(e => e.token !== token)
  filtered.push({ token, txid, ts: ts ?? Date.now() })
  const capped = filtered.slice(-MAX_STORED)
  await store.putMeta(REACHABILITY_TOKENS_META, capped)
  return capped.length
}

/** The manifest tokens this node has published (newest last) — serves GET /reachability. */
export async function readPublishedTokens (store) {
  const list = (await store.getMeta(REACHABILITY_TOKENS_META, [])) || []
  return list.map(e => e.token)
}
