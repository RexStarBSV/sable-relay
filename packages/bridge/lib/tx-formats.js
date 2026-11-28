import { createHash } from 'node:crypto'
import { Transaction, Beef, Utils } from '@bsv/sdk'
import { parseTx } from './output-parser.js'

/**
 * Detect and parse the transaction encodings a broadcaster may be handed:
 * raw, EF (BRC-30), BEEF (BRC-62 and BRC-96) and Atomic BEEF (BRC-95).
 * Parsing is attacker-controlled input: everything throws a SubmissionError, never anything else.
 */

export const MAX_BEEF_TXS = 64

export class SubmissionError extends Error {
  /** @param {'MALFORMED'|'INVALID_BEEF'} code */
  constructor (code, message) {
    super(message)
    this.code = code
  }
}

const EF_MARKER = Buffer.from('0000000000ef', 'hex')

function sha256d (b) {
  return createHash('sha256').update(createHash('sha256').update(b).digest()).digest()
}

/** Txid (display hex) of raw transaction bytes. */
export function txidOfBytes (bytes) {
  return Buffer.from(sha256d(bytes)).reverse().toString('hex')
}

/** @returns {'atomic-beef'|'beef'|'ef'|'raw'} */
export function classifyTxBytes (buf) {
  if (buf.length >= 4) {
    if (buf[0] === 0x01 && buf[1] === 0x01 && buf[2] === 0x01 && buf[3] === 0x01) return 'atomic-beef'
    if ((buf[0] === 0x01 || buf[0] === 0x02) && buf[1] === 0x00 && buf[2] === 0xbe && buf[3] === 0xef) return 'beef'
  }
  if (buf.length >= 10 && buf.subarray(4, 10).equals(EF_MARKER)) return 'ef'
  return 'raw'
}

function parseRaw (bytes) {
  const rawHex = Buffer.from(bytes).toString('hex')
  let parsed
  try { parsed = parseTx(rawHex) } catch { throw new SubmissionError('MALFORMED', 'transaction does not parse') }
  // The SDK reader does not fail on short or long input, so demand that parsing consumed every byte, exactly.
  let exact = false
  try {
    const r = new Utils.Reader(Array.from(bytes))
    const t = Transaction.fromReader(r)
    exact = r.pos === r.length && t.toHex() === rawHex
  } catch { exact = false }
  if (!exact) throw new SubmissionError('MALFORMED', 'transaction has missing, trailing or non-canonical bytes')
  if (parsed.inputs.length === 0 || parsed.outputs.length === 0) throw new SubmissionError('MALFORMED', 'transaction has no inputs or no outputs')
  return { txid: parsed.txid, rawHex }
}

/**
 * @param {Buffer} buf
 * @param {{ maxBeefTxs?: number, structure?: boolean }} [opts] structure: require Beef.isValid (default true)
 * @returns {{ format: string, txid: string, rawHex: string, ancestors: Array<{txid:string, rawHex:string}>, originalBytes: Buffer, beef: Beef|null }}
 */
export function parseSubmission (buf, opts = {}) {
  const maxBeefTxs = opts.maxBeefTxs || MAX_BEEF_TXS
  const structure = opts.structure !== false
  const format = classifyTxBytes(buf)

  if (format === 'raw') {
    const { txid, rawHex } = parseRaw(buf)
    return { format, txid, rawHex, ancestors: [], originalBytes: buf, beef: null }
  }

  if (format === 'ef') {
    let raw
    try {
      const t = Transaction.fromEF(Array.from(buf))
      if (t.toHexEF() !== buf.toString('hex')) throw new Error('not canonical')
      raw = Buffer.from(t.toBinary())
    } catch { throw new SubmissionError('MALFORMED', 'extended-format transaction does not parse exactly') }
    const { txid, rawHex } = parseRaw(raw)
    return { format, txid, rawHex, ancestors: [], originalBytes: buf, beef: null }
  }

  // BEEF and Atomic BEEF
  let beef
  try {
    const r = new Utils.Reader(Array.from(buf))
    beef = Beef.fromReader(r)
    if (r.pos !== r.length) throw new Error('length mismatch')
  } catch { throw new SubmissionError('INVALID_BEEF', 'BEEF does not parse exactly') }
  if (beef.txs.length < 1) throw new SubmissionError('INVALID_BEEF', 'BEEF holds no transaction')
  if (beef.txs.length > maxBeefTxs) throw new SubmissionError('INVALID_BEEF', `BEEF holds more than ${maxBeefTxs} transactions`)
  if (structure) {
    let ok = false
    try { ok = beef.isValid(false) } catch { ok = false }
    if (!ok) throw new SubmissionError('INVALID_BEEF', 'BEEF is not structurally valid')
  } else {
    try { beef.sortTxs() } catch { throw new SubmissionError('INVALID_BEEF', 'BEEF cannot be ordered') }
  }

  // The txid is always computed from the raw bytes here, never taken from the BEEF.
  const items = []
  for (const btx of beef.txs) {
    if (btx.isTxidOnly || btx.rawTx == null) throw new SubmissionError('INVALID_BEEF', 'BEEF holds a transaction without its bytes')
    const bytes = Buffer.from(btx.rawTx)
    items.push({ txid: txidOfBytes(bytes), bytes, proven: btx.bumpIndex !== undefined && btx.bumpIndex !== null })
  }
  let subject
  if (format === 'atomic-beef') {
    subject = items.find(i => i.txid === beef.atomicTxid)
    if (!subject) throw new SubmissionError('INVALID_BEEF', 'Atomic BEEF does not hold its subject transaction')
  } else {
    subject = items[items.length - 1]
  }
  const parsedSubject = parseRaw(subject.bytes)
  const ancestors = []
  for (const it of items) {
    if (it === subject || it.proven) continue
    const p = parseRaw(it.bytes)
    ancestors.push({ txid: p.txid, rawHex: p.rawHex })
  }
  return { format, txid: parsedSubject.txid, rawHex: parsedSubject.rawHex, ancestors, originalBytes: buf, beef }
}

/**
 * The bytes to hand to the upstream ARC for a submission. ARC's documented inputs are raw, EF and
 * BEEF (BRC-62); the @bsv/sdk ARC client only ever sends EF or raw hex, and nothing offline says ARC
 * takes Atomic BEEF (BRC-95, prefix 01010101), so an Atomic BEEF is never forwarded as it came:
 * it becomes the subject's EF (every input's source transaction is in the BEEF), or the raw
 * transaction when that is not possible (its unmined parents are broadcast first, separately).
 * Raw, EF and plain BEEF are forwarded unchanged.
 * @returns {Buffer}
 */
export function upstreamBodyFor (sub) {
  if (sub.format !== 'atomic-beef') return sub.originalBytes
  try {
    const tx = sub.beef && sub.beef.findAtomicTransaction(sub.txid)
    if (tx) return Buffer.from(tx.toHexEF(), 'hex')
  } catch { /* fall through to raw */ }
  return Buffer.from(sub.rawHex, 'hex')
}
