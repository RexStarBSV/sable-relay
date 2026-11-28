import { Transaction, P2PKH, PrivateKey, SatoshisPerKilobyte } from '@bsv/sdk'
import { getIdentity, BRC29_PROTOCOL } from './bridge-identity.js'
import { pubkeyToHash160, checkTxForWatched } from './output-parser.js'

/**
 * Sweep: move coins received on BRC-29 derived keys (BRC-121 and BRC-105 payments) to the bridge's
 * main address. MANUAL ONLY: there is no automatic sweep.
 *
 * The main wallet code signs every input with the main key, so derived-key outputs are never put in
 * the `utxos` sublevel; only the sweep output, which is locked to the main key, goes there.
 *
 * Order of writes (a crash at any point leaves nothing lost):
 *   0  check every candidate against the network (before the 200-input cap, 10 at a time under one deadline): a record whose coin is dead (its payment
 *      transaction rejected or a double spend per ARC) is marked 'dead' and never blocks a sweep; one
 *      the network cannot vouch for is left for a later run; inputs worth less than about twice their
 *      own fee are left out and reported
 *   1  build and sign the sweep from the receive records (derived keys, transaction only)
 *   2  mark the records 'sweeping' with the sweep txid and its raw bytes, durably
 *   3  broadcast under the STRONG rule (ARC ACCEPTED_BY_NETWORK, SEEN_ON_NETWORK or MINED, or a
 *      WhatsOnChain 200; a P2P getdata never counts). Records that were never confirmed on the
 *      network send their payment tx first.
 *   4  accepted: records 'swept', the sweep output joins `utxos`, the sweep tx is stored
 *      not accepted (or an ambiguous failure): the records STAY 'sweeping' with the stored bytes, and
 *      the next run rebroadcasts the same bytes. Building a different sweep would conflict with one
 *      that may be on the network. Only an explicit operator abandon decides them, from the network: a live
 *      sweep is recorded as swept, a dead one releases its records, an unknown one is refused; an abandon
 *      job never builds a new sweep.
 * A run that starts with 'sweeping' records rebroadcasts the stored sweep transaction first (the
 * same bytes; broadcasting twice is harmless) and finishes step 4, so a crash after step 3 heals.
 *
 * Fee: payments.sweepFeeSatsPerKb, default 100 sat/kB (BSV miners take far less; the main-wallet
 * send path uses 1000, which would overpay by ten times here).
 */

export const DUST = 546
export const DEFAULT_SWEEP_FEE_PER_KB = 100
/** Size of a signed P2PKH input, bytes. */
export const P2PKH_INPUT_BYTES = 148

/** Fee a single input adds at this rate. */
export const inputFee = (feeSatsPerKb) => Math.ceil(P2PKH_INPUT_BYTES * feeSatsPerKb / 1000)
export const MAX_SWEEP_INPUTS = 200
const SWEEPABLE_EXTRA = ['verified', 'not-broadcast']

/**
 * Build and sign a sweep transaction. Pure: no store, no network.
 * @param {{ config: object, records: object[], feeSatsPerKb?: number }} o
 * @returns {Promise<{ tx: Transaction, txid: string, rawHex: string, inputs: Array<{txid:string,vout:number}>, total: number, sweepSats: number }>}
 */
export async function buildSweep ({ config, records, feeSatsPerKb = DEFAULT_SWEEP_FEE_PER_KB }) {
  if (!records.length) throw new Error('nothing to sweep')
  const { keyDeriver } = getIdentity(config)
  const mainAddress = PrivateKey.fromWif(config.wif).toPublicKey().toAddress()
  const p2pkh = new P2PKH()
  const tx = new Transaction()
  let total = 0
  for (const r of records) {
    const source = Transaction.fromHex(r.rawHex)
    const out = source.outputs[r.vout]
    if (!out) throw new Error(`record ${r.txid}:${r.vout} has no such output`)
    const key = keyDeriver.derivePrivateKey(BRC29_PROTOCOL, `${r.derivationPrefix} ${r.derivationSuffix}`, r.senderIdentityKey)
    tx.addInput({
      sourceTransaction: source,
      sourceOutputIndex: r.vout,
      unlockingScriptTemplate: p2pkh.unlock(key, 'all', false, out.satoshis, out.lockingScript)
    })
    total += out.satoshis
  }
  tx.addOutput({ lockingScript: p2pkh.lock(mainAddress), change: true })
  await tx.fee(new SatoshisPerKilobyte(feeSatsPerKb))
  await tx.sign()
  const sweepSats = tx.outputs[0].satoshis
  return {
    tx,
    txid: tx.id('hex'),
    rawHex: tx.toHex(),
    inputs: records.map(r => ({ txid: r.txid, vout: r.vout })),
    total,
    sweepSats
  }
}

async function recordSweepOutput ({ config, store, txid, rawHex }) {
  await store.putTx(txid, rawHex)
  const hash160 = pubkeyToHash160(config.pubkeyHex || getIdentity(config).publicKeyHex)
  for (const m of checkTxForWatched(rawHex, new Set([hash160])).matches) {
    await store.putUtxo({ txid, vout: m.vout, satoshis: m.satoshis, scriptHex: m.scriptHex, address: config.pubkeyHex || getIdentity(config).publicKeyHex })
  }
}

/**
 * @param {object} o
 * @param {object} o.config
 * @param {object} o.store
 * @param {(job: { txid: string, rawHex: string, ancestors: Array<{txid:string,rawHex:string}> }) => Promise<boolean>} o.broadcast
 *   true only under the strong acceptance rule
 * @param {(txid: string) => Promise<'alive'|'dead'|'unknown'>} [o.checkLive]  network state of a payment (or sweep) txid
 * @param {(type: string, message: string, data?: object) => void} [o.log]
 * @param {string[]} [o.includeStates]  extra states to sweep: 'verified', 'not-broadcast'. A 'not-broadcast'
 *   record is a payment the bridge refused: sweeping it with includeStates charges a payer who was refused.
 * @param {number} [o.maxInputs]
 * @param {boolean} [o.abandon]  operator decision about 'sweeping' records: live sweep -> recorded as swept; dead -> released; unknown -> refused. Builds no new sweep in the same job.
 * @param {number} [o.livenessConcurrency]  liveness checks in flight at once (default 10)
 * @param {number} [o.livenessDeadlineMs]  overall deadline for the liveness checks (default 120000)
 */
export async function runSweep ({ config, store, broadcast, checkLive = async () => 'unknown', log = () => {}, includeStates = [], maxInputs = MAX_SWEEP_INPUTS, feeSatsPerKb, abandon = false, livenessConcurrency = 10, livenessDeadlineMs = 120000 }) {
  const extra = includeStates.filter(s => SWEEPABLE_EXTRA.includes(s))
  const fee = feeSatsPerKb || (config.payments && config.payments.sweepFeeSatsPerKb) || DEFAULT_SWEEP_FEE_PER_KB
  const cap = Math.min(Math.max(1, Number(maxInputs) || MAX_SWEEP_INPUTS), MAX_SWEEP_INPUTS)

  // Operator abandon: decide the fate of interrupted sweeps from the network, never build a new sweep in this job.
  // A sweep that is live (it propagated) is recorded as swept; a dead one releases its records;
  // one the network cannot vouch for either way is refused (a new sweep could double spend it).
  if (abandon) {
    const stuck = (await store.getReceiveRecords({ states: ['sweeping'] })).filter(r => r.sweptTxid)
    const byTxid = new Map()
    for (const r of stuck) {
      if (!byTxid.has(r.sweptTxid)) byTxid.set(r.sweptTxid, { rawHex: r.sweepRawHex, outs: [] })
      byTxid.get(r.sweptTxid).outs.push({ txid: r.txid, vout: r.vout })
    }
    const recordedSwept = []
    const released = []
    const refused = []
    for (const [txid, g] of byTxid) {
      let st = 'unknown'
      try { st = await checkLive(txid) } catch (err) { log('step', `Could not check sweep ${txid}: ${err.message}`) }
      if (st === 'alive') {
        await store.markSwept(g.outs, txid)
        if (g.rawHex) await recordSweepOutput({ config, store, txid, rawHex: g.rawHex })
        recordedSwept.push(txid)
        log('step', `Sweep ${txid} is on the network: recorded as swept (its output joins the wallet's coins).`)
      } else if (st === 'dead') {
        await store.markReceiveState(g.outs, { state: 'accepted', sweptTxid: null, sweepRawHex: null, sweepNeedsParent: false })
        released.push(txid)
        log('step', `Sweep ${txid} is dead (rejected or double spent): its ${g.outs.length} record(s) are 'accepted' again.`)
      } else {
        refused.push(txid)
        log('error', `Cannot abandon sweep ${txid}: the network gives no answer on whether it propagated. A new sweep could double spend it, so its records stay 'sweeping'. Check it on a block explorer or your own node, then run again.`, { txid })
      }
    }
    log('done', `Abandon finished: ${recordedSwept.length} recorded as swept, ${released.length} released, ${refused.length} refused. No new sweep is built in this job; run the sweep again.`, { txid: null, swept: 0 })
    return { txid: null, swept: 0, abandon: { recordedSwept, released, refused } }
  }

  // Heal an interrupted run first: rebroadcast the stored sweep and finish the bookkeeping.
  const pending = await store.getReceiveRecords({ states: ['sweeping'] })
  const groups = new Map()
  for (const r of pending) {
    if (!r.sweptTxid || !r.sweepRawHex) continue
    if (!groups.has(r.sweptTxid)) groups.set(r.sweptTxid, { rawHex: r.sweepRawHex, outs: [], parents: [] })
    const g = groups.get(r.sweptTxid)
    g.outs.push({ txid: r.txid, vout: r.vout })
    if (r.sweepNeedsParent) g.parents.push({ txid: r.txid, rawHex: r.rawHex })
  }
  const resumed = []
  const stillSweeping = []
  for (const [txid, g] of groups) {
    log('step', `Resuming interrupted sweep ${txid}`)
    if (await broadcast({ txid, rawHex: g.rawHex, ancestors: g.parents })) {
      await store.markSwept(g.outs, txid)
      await recordSweepOutput({ config, store, txid, rawHex: g.rawHex })
      resumed.push(txid)
      log('step', `Interrupted sweep ${txid} accepted`)
    } else {
      stillSweeping.push(txid)
      log('step', `Interrupted sweep ${txid} still not accepted; its records stay 'sweeping' and the same bytes are tried again next run (abandon to release them)`)
    }
  }

  // Candidates: inputs worth more than about twice their own fee. Never-unknown records first, oldest
  // first; records the network could not vouch for in an earlier run come after them, least recently
  // tried first, so a stuck record never takes a slot ahead of newer coins.
  const states = ['accepted', ...extra]
  const minInput = 2 * inputFee(fee)
  const all = await store.getReceiveRecords({ states })
  const small = all.filter(r => !(Number(r.satoshis) >= minInput))
  const eligible = all.filter(r => Number(r.satoshis) >= minInput).sort((a, b) => {
    const ua = a.unknownAt || 0
    const ub = b.unknownAt || 0
    if (!ua !== !ub) return ua ? 1 : -1
    return ua ? ua - ub : (a.createdAt || 0) - (b.createdAt || 0)
  })
  const skippedSmall = small.length
  const skippedSats = small.reduce((n, r) => n + (Number(r.satoshis) || 0), 0)
  if (skippedSmall) log('step', `Left out ${skippedSmall} output(s) worth ${skippedSats} sats: each is worth less than about twice its own fee (${minInput} sats at ${fee} sat/kB).`)

  // The liveness filter comes BEFORE the cap. Checks run in bounded parallel batches under an overall
  // deadline. Dead coins never block a sweep; a coin the network cannot vouch for waits for a later run.
  const records = []
  let dead = 0
  let unverified = 0
  let unchecked = 0
  const deadlineAt = Date.now() + livenessDeadlineMs
  const conc = Math.max(1, Math.floor(livenessConcurrency) || 1)
  for (let i = 0; i < eligible.length && records.length < cap; i += conc) {
    if (Date.now() > deadlineAt) { unchecked = eligible.length - i; log('step', `Liveness check deadline reached; ${unchecked} record(s) not checked this run.`); break }
    const batch = eligible.slice(i, i + conc)
    const results = await Promise.all(batch.map(async (r) => {
      let timer
      try {
        const cutoff = new Promise(resolve => { timer = setTimeout(() => resolve('unknown'), Math.max(1, deadlineAt - Date.now())) })
        return await Promise.race([checkLive(r.txid), cutoff])
      } catch (err) { log('step', `Could not check ${r.txid}: ${err.message}`); return 'unknown' } finally { clearTimeout(timer) }
    }))
    for (let k = 0; k < batch.length; k++) {
      const r = batch[k]
      const st = results[k]
      if (st === 'dead') {
        await store.markReceiveState([{ txid: r.txid, vout: r.vout }], { state: 'dead', deadAt: Date.now(), deadReason: 'payment transaction rejected or double spent per ARC' })
        dead++
        log('step', `Record ${r.txid}:${r.vout} is dead (its coin is spent or the payment was rejected); marked 'dead', not swept.`)
      } else if (st === 'unknown' && r.state === 'accepted') {
        unverified++
        await store.markReceiveState([{ txid: r.txid, vout: r.vout }], { unknownAt: Date.now(), unknownCount: (r.unknownCount || 0) + 1 })
        log('step', `Record ${r.txid}:${r.vout} could not be confirmed on the network now; left for a later run.`)
      } else if (records.length < cap) records.push(r)
    }
  }
  records.sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0))
  const extras = { resumed, skippedSmall, skippedSats, dead, unverified, unchecked, stillSweeping }
  if (!records.length) {
    log('done', resumed.length ? 'Resumed sweep finished; nothing else to sweep.' : 'Nothing to sweep.', { txid: null, swept: 0, ...extras })
    return { txid: null, swept: 0, ...extras }
  }

  log('step', `Building a sweep of ${records.length} received output(s) at ${fee} sat/kB`)
  const built = await buildSweep({ config, records, feeSatsPerKb: fee })
  if (built.sweepSats < DUST) {
    log('done', `Not worth sweeping: ${built.total} sats in, ${built.sweepSats} sats after the fee (dust limit ${DUST}).`, { txid: null, swept: 0, ...extras })
    return { txid: null, swept: 0, belowDust: true, ...extras }
  }

  // Step 2: durable intent before anything leaves this machine.
  const needParent = new Set(records.filter(r => r.state !== 'accepted').map(r => `${r.txid}:${r.vout}`))
  await store.markReceiveState(built.inputs.filter(i => !needParent.has(`${i.txid}:${i.vout}`)), { state: 'sweeping', sweptTxid: built.txid, sweepRawHex: built.rawHex, sweepNeedsParent: false })
  await store.markReceiveState(built.inputs.filter(i => needParent.has(`${i.txid}:${i.vout}`)), { state: 'sweeping', sweptTxid: built.txid, sweepRawHex: built.rawHex, sweepNeedsParent: true })

  // Payment transactions that were never confirmed on the network go first.
  const ancestors = records.filter(r => r.state !== 'accepted').map(r => ({ txid: r.txid, rawHex: r.rawHex }))
  let ok = false
  try {
    ok = await broadcast({ txid: built.txid, rawHex: built.rawHex, ancestors })
  } catch (err) {
    log('step', `Broadcast error: ${err.message}`)
  }
  if (!ok) {
    // Ambiguous: the sweep may be on the network. Keep 'sweeping' and the stored bytes; rebroadcast the same bytes next run.
    log('error', `The sweep ${built.txid} was not accepted under the strong rule. The records stay 'sweeping' with the stored transaction; the next run rebroadcasts the same bytes (or abandon to release them).`, { txid: built.txid })
    return { txid: built.txid, swept: 0, failed: true, ...extras }
  }
  await store.markSwept(built.inputs, built.txid)
  await recordSweepOutput({ config, store, txid: built.txid, rawHex: built.rawHex })
  log('done', `Swept ${records.length} output(s), ${built.sweepSats} sats to the main address.`, { txid: built.txid, swept: records.length, sats: built.sweepSats, ...extras })
  return { txid: built.txid, swept: records.length, sats: built.sweepSats, ...extras }
}
