/**
 * Which on-chain registry records count.
 *
 * A record names a key in its payload, but anyone can pay to write a record naming any key. A record
 * counts only if its own transaction has an input unlocked by that key: the P2PKH unlocking script holds a
 * signature and the public key, and the chain only accepts the spend if the key matches the coin it
 * spends, so a key that appears there signed this transaction. Records that fail this are ignored, for
 * register, deregister and update alike.
 *
 * The record's `timestamp` is chosen by its writer, and the newest timestamp wins when two records
 * compete, so a timestamp far in the future would win forever. A record counts only if its timestamp is
 * at most two hours after the block time (when the block time is known) or after the current time.
 */

import { Transaction, Spend, PublicKey, P2PKH } from '@bsv/sdk'

export const MAX_FUTURE_SECONDS = 2 * 60 * 60

function hex (bytes) {
  return Buffer.from(bytes).toString('hex')
}

/**
 * @param {import('@bsv/sdk').Transaction} tx
 * @param {string} pubkeyHex compressed public key, hex
 * @returns {boolean} true if some input is a P2PKH unlock (signature, then that public key)
 */
export function inputSignedBy (tx, pubkeyHex) {
  const want = String(pubkeyHex).toLowerCase()
  for (const input of tx.inputs) {
    const chunks = input.unlockingScript ? input.unlockingScript.chunks : null
    if (!chunks || chunks.length !== 2 || !chunks[0].data || !chunks[1].data) continue
    const sig = chunks[0].data
    // DER signature plus one sighash byte
    if (sig.length < 9 || sig.length > 73 || sig[0] !== 0x30) continue
    if (hex(chunks[1].data) === want) return true
  }
  return false
}

/**
 * @param {object} entry decoded record (timestamp in unix seconds)
 * @param {{ blockTime?: number|null, now?: number }} [o] blockTime in unix seconds when known, now in ms
 */
export function timestampOk (entry, { blockTime = null, now = Date.now() } = {}) {
  const t = Number(entry && entry.timestamp)
  if (!Number.isFinite(t)) return true // no timestamp: it ranks as 0 and never beats a real one
  const ref = Number.isFinite(blockTime) && blockTime > 0 ? blockTime : Math.floor(now / 1000)
  return t <= ref + MAX_FUTURE_SECONDS
}

/**
 * @returns {{ ok: true } | { ok: false, reason: 'unsigned' | 'future' }}
 */
export function acceptRecord (tx, entry, o = {}) {
  if (!entry || !entry.pubkey || !inputSignedBy(tx, hex(entry.pubkey))) return { ok: false, reason: 'unsigned' }
  if (!timestampOk(entry, o)) return { ok: false, reason: 'future' }
  return { ok: true }
}

/**
 * The full check. inputSignedBy only looks at the shape of an unlocking script; a coin locked by a script
 * that simply drops two pushes accepts any "signature" and any "public key". So for an input that names the
 * key, this also requires:
 *   1. the output it spends is exactly P2PKH to hash160(that key), and
 *   2. the unlocking script really validates against that output (full script execution with the SDK Spend,
 *      checking the signature over this transaction), and
 *   3. the signature commits to all outputs (SIGHASH_ALL, with or without ANYONECANPAY), so the record
 *      itself is covered and an old signature cannot be moved to a new transaction.
 * When the source transaction cannot be obtained the record does not count.
 *
 * @param {import('@bsv/sdk').Transaction} tx
 * @param {string} pubkeyHex compressed public key, hex
 * @param {(txid: string) => Promise<string|import('@bsv/sdk').Transaction|null>} getSourceTx raw hex or Transaction of the parent, or null
 * @returns {Promise<{ ok: true } | { ok: false, reason: 'unsigned' | 'no-source' | 'not-p2pkh' | 'bad-signature' | 'unavailable' }>}
 */
export async function verifyRecordInput (tx, pubkeyHex, getSourceTx) {
  const want = String(pubkeyHex).toLowerCase()
  let wantLock
  try {
    wantLock = new P2PKH().lock(PublicKey.fromString(want).toAddress()).toHex()
  } catch {
    return { ok: false, reason: 'unsigned' }
  }
  let reason = 'unsigned'
  let unavailable = false
  for (let i = 0; i < tx.inputs.length; i++) {
    const input = tx.inputs[i]
    const chunks = input.unlockingScript ? input.unlockingScript.chunks : null
    if (!chunks || chunks.length !== 2 || !chunks[0].data || !chunks[1].data) continue
    const sig = chunks[0].data
    if (sig.length < 9 || sig.length > 73 || sig[0] !== 0x30) continue
    if (hex(chunks[1].data) !== want) continue
    // This input claims to be signed by the key. Prove it.
    // getSourceTx returns null when the parent definitively does not exist, and throws when it could not be
    // fetched (rate limit, timeout, outage). The second is "unavailable": the record is neither accepted nor
    // refused, and the caller must treat the key's state as unknown and retry later.
    let src = null
    try { src = await getSourceTx(input.sourceTXID) } catch { unavailable = true; continue }
    if (typeof src === 'string') { try { src = Transaction.fromHex(src) } catch { src = null } }
    if (!src || !src.outputs || !src.outputs[input.sourceOutputIndex] || src.id('hex') !== input.sourceTXID) { reason = 'no-source'; continue }
    const out = src.outputs[input.sourceOutputIndex]
    if (out.lockingScript.toHex() !== wantLock) { reason = 'not-p2pkh'; continue }
    if ((sig[sig.length - 1] & 0x1f) !== 0x01) { reason = 'bad-signature'; continue }
    try {
      const spend = new Spend({
        sourceTXID: input.sourceTXID,
        sourceOutputIndex: input.sourceOutputIndex,
        sourceSatoshis: out.satoshis,
        lockingScript: out.lockingScript,
        transactionVersion: tx.version,
        otherInputs: tx.inputs.filter((_, j) => j !== i),
        outputs: tx.outputs,
        unlockingScript: input.unlockingScript,
        inputSequence: input.sequence,
        inputIndex: i,
        lockTime: tx.lockTime
      })
      if (spend.validate() === true) return { ok: true }
    } catch {}
    reason = 'bad-signature'
  }
  return { ok: false, reason: unavailable ? 'unavailable' : reason }
}

/**
 * Wrap a parent fetcher with a bounded retry. `fetch(txid)` returns hex or null (definitively absent) or throws.
 * A throw that `isNotFound` recognises becomes null; any other throw is retried with a growing delay and, when
 * the attempts run out, rethrown so the record verifies as 'unavailable' rather than being dropped.
 */
export function retryingSource (fetch, { attempts = 3, delayMs = 500, isNotFound = () => false, sleep = (ms) => new Promise(r => setTimeout(r, ms)) } = {}) {
  return async (txid) => {
    let last
    for (let i = 0; i < attempts; i++) {
      try { return await fetch(txid) } catch (e) {
        if (isNotFound(e)) return null
        last = e
        if (i < attempts - 1) await sleep(delayMs * (i + 1))
      }
    }
    throw last
  }
}

/**
 * acceptRecord plus the full signature check. Use this wherever the source transaction can be fetched.
 * @param {import('@bsv/sdk').Transaction} tx
 * @param {object} entry
 * @param {(txid: string) => Promise<string|import('@bsv/sdk').Transaction|null>} getSourceTx
 * @param {{ blockTime?: number|null, now?: number }} [o]
 * @returns {Promise<{ ok: true } | { ok: false, reason: string }>}
 */
export async function acceptRecordVerified (tx, entry, getSourceTx, o = {}) {
  const quick = acceptRecord(tx, entry, o)
  if (!quick.ok) return quick
  return verifyRecordInput(tx, hex(entry.pubkey), getSourceTx)
}
