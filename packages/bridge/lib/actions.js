/**
 * Shared action logic for register, deregister, and fund.
 * Used by both CLI (cli.js) and StatusServer (status-server.js).
 *
 * Each function accepts a pluggable logger: log(type, message, data?)
 *   type: 'step' | 'done' | 'error'
 */

import { join } from 'node:path'
import { resolveAdvertised, classifyEndpoint } from './endpoint-util.js'
import { INIT_TEMPLATE_ENDPOINTS } from './personal-mode.js'

/**
 * Whether this identity may be an onion identity: its transactions must not leave over direct BSV P2P.
 * Fails closed. It is an onion if onion.hostnameFile is set at all (readable or not: the Tor directory is
 * often unreadable to the CLI user), if any configured endpoint string is an onion, or if the endpoint
 * cannot be resolved. The caller may pass the endpoints the key's own on-chain record names.
 */
/**
 * allTor, or BSV P2P switched off: this process must not open a BSV P2P connection of its own. A send then goes
 * through Tor (ARC) or is refused with the transaction printed, exactly like an onion identity's.
 */
export function noDirectP2P (config) {
  return config?.allTor === true || config?.p2p?.enabled === false
}

export function identityIsOnion (config, ownRecordEndpoints = []) {
  if (config?.onion?.hostnameFile) return true
  const raw = [config?.endpoint, ...(Array.isArray(config?.endpoints) ? config.endpoints : []), ...ownRecordEndpoints]
  if (raw.some(e => typeof e === 'string' && e && classifyEndpoint(e).kind === 'onion')) return true
  // No endpoint configured at all (a wallet-only config): the key's own on-chain record may name an onion,
  // and this machine cannot tell, so a send is treated as onion (Tor/ARC or refuse).
  if (!raw.some(e => typeof e === 'string' && e)) return true
  try {
    const adv = resolveAdvertised(config)
    return [adv.endpoint, ...adv.endpoints].some(e => e && classifyEndpoint(e).kind === 'onion')
  } catch {
    return true
  }
}

/**
 * Connect to a BSV P2P node and return its handshake height. Used only for identities that do not hide behind an onion.
 */
async function connectP2P (log, bsvClientFactory) {
  const { BSVNodeClient } = await import('./bsv-node-client.js')
  log('step', 'Connecting to BSV network...')
  const bsvNode = bsvClientFactory ? bsvClientFactory() : new BSVNodeClient()
  let chainTipHeight = 0
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => { bsvNode.disconnect(); reject(new Error('BSV node connection timeout (15s)')) }, 15000)
    bsvNode.on('handshake', ({ startHeight }) => { clearTimeout(timeout); chainTipHeight = startHeight; resolve() })
    bsvNode.on('error', (err) => { clearTimeout(timeout); reject(err) })
    bsvNode.connect()
  })
  log('step', `Syncing headers to ${chainTipHeight}...`)
  await bsvNode.waitForSync(chainTipHeight, 60000)
  log('step', `Headers synced to ${bsvNode.bestHeight}`)
  return bsvNode
}

/**
 * Send transactions in order. For an onion identity: through Tor (ARC) only, and when that is not possible
 * nothing is sent and the error carries every transaction so it can be sent from elsewhere. Otherwise over
 * BSV P2P as before. Returns after the last one has been handed over.
 * @param {Array<{label: string, hex: string}>} txs
 */
export async function sendTxs (txs, { config, dialPolicy, torBroadcast, bsvClientFactory, log, settleMs = 2000 }) {
  const noP2P = noDirectP2P(config)
  if (noP2P || identityIsOnion(config)) {
    const all = txs.map(t => `${t.label} transaction: ${t.hex}`).join(' ')
    if (!dialPolicy || !dialPolicy.hasTor) {
      throw new Error(`Not broadcast: ${noP2P ? 'BSV P2P is off (allTor or p2p.enabled false) and' : "this key's endpoint is an onion, and a direct send would tie your IP address to it;"} no Tor route is configured (tor.socks). Send the transactions from another machine. ${all}`)
    }
    log('step', 'Sending through Tor (ARC); no direct connection is made')
    for (let i = 0; i < txs.length; i++) {
      try {
        await torBroadcast(txs[i].hex, dialPolicy)
      } catch (e) {
        const already = i > 0 ? ` The ${txs.slice(0, i).map(t => t.label.toLowerCase()).join(' and ')} was already sent.` : ''
        throw new Error(`Not broadcast: ${e.message}${already} ${all}`)
      }
    }
    return
  }
  const bsvNode = await connectP2P(log, bsvClientFactory)
  try {
    for (const t of txs) {
      bsvNode.pushTx(t.hex)
      log('step', `${t.label} pushed to BSV network`)
      await new Promise(r => setTimeout(r, settleMs))
    }
  } finally {
    bsvNode.disconnect()
  }
}

/**
 * Register this bridge on the relay mesh.
 * Builds stake bond + registration tx, broadcasts via BSV P2P.
 *
 * @param {object} opts
 * @param {object} opts.config - Bridge config (wif, pubkeyHex, endpoint, meshId, capabilities, dataDir)
 * @param {object} opts.store  - Open PersistentStore instance
 * @param {function} opts.log  - Logger: (type, message, data?) => void
 * @returns {object} { stakeTxid, registrationTxid }
 */
export async function runRegister ({ config, store, log, dialPolicy = null, torBroadcast = broadcastOverTor, bsvClientFactory = null }) {
  // What gets written is permanent, so check it before anything is built or broadcast. This also runs
  // before the stake bond goes out: a bad endpoint must not cost a bond.
  const adv = resolveAdvertised(config)
  const { assertRegistrableEndpoint } = await import('@relay-federation/registry/lib/cbor.js')
  if (!adv.endpoint) throw new Error('No endpoint to register. Set "endpoint" (or onion.hostnameFile) in config.json.')
  if (INIT_TEMPLATE_ENDPOINTS.includes(adv.endpoint)) throw new Error('The endpoint in config.json is still the init template. Set a real endpoint first.')
  assertRegistrableEndpoint(adv.endpoint)
  for (const ep of adv.endpoints) assertRegistrableEndpoint(ep)
  log('step', `Pubkey:       ${config.pubkeyHex}`)
  log('step', `Endpoint:     ${adv.endpoint}`)
  if (adv.endpoints.length) log('step', `Also:         ${adv.endpoints.join(', ')}`)
  log('step', `Mesh:         ${config.meshId}`)
  log('step', `Capabilities: ${config.capabilities.join(', ')}`)

  const { buildRegistrationTx } = await import('@relay-federation/registry/lib/registration.js')

  // Get UTXOs from local store
  const localUtxos = await store.getUnspentUtxos()

  if (!localUtxos.length) {
    throw new Error('No UTXOs found. Fund your bridge first: relay-bridge fund <rawTxHex>')
  }

  // Map local UTXO format to what buildRegistrationTx expects
  const utxos = []
  for (const u of localUtxos) {
    const rawHex = await store.getTx(u.txid)
    if (!rawHex) {
      log('step', `Warning: No source tx for UTXO ${u.txid}:${u.vout}, skipping`)
      continue
    }
    utxos.push({ tx_hash: u.txid, tx_pos: u.vout, value: u.satoshis, rawHex })
  }

  if (!utxos.length) {
    throw new Error('No usable UTXOs (missing source transactions).')
  }

  // Step 1: build the stake bond tx
  const { buildStakeBondTx } = await import('@relay-federation/registry/lib/stake-bond.js')
  const { MIN_STAKE_SATS } = await import('@relay-federation/common/protocol')

  log('step', `Building stake bond (${MIN_STAKE_SATS} sats)...`)
  const stakeBond = await buildStakeBondTx({ wif: config.wif, utxos })
  log('step', `Stake bond txid: ${stakeBond.txid}`)

  // Step 2: build the registration tx using the real stake bond txid, funded by the bond's change output
  const stakeTxid = new Uint8Array(Buffer.from(stakeBond.txid, 'hex'))
  const { Transaction } = await import('@bsv/sdk')
  const stakeParsed = Transaction.fromHex(stakeBond.txHex)
  const changeOutput = stakeParsed.outputs[1]
  const regUtxos = []
  if (changeOutput && changeOutput.satoshis > 0) {
    regUtxos.push({ tx_hash: stakeBond.txid, tx_pos: 1, value: changeOutput.satoshis, rawHex: stakeBond.txHex })
  }
  if (!regUtxos.length) {
    throw new Error('Stake bond consumed all funds. No UTXOs left for registration tx.')
  }

  const { txHex, txid } = await buildRegistrationTx({
    wif: config.wif,
    utxos: regUtxos,
    endpoint: adv.endpoint,
    endpoints: adv.endpoints,
    capabilities: config.capabilities,
    versions: ['1.0'],
    networkVersion: '1.0',
    stakeTxid,
    meshId: config.meshId
  })

  // Both go out over Tor when any endpoint is an onion (or nothing goes out); otherwise over BSV P2P.
  await sendTxs([{ label: 'Stake bond', hex: stakeBond.txHex }, { label: 'Registration', hex: txHex }],
    { config, dialPolicy, torBroadcast, bsvClientFactory, log })
  log('done', `Registration broadcast! txid: ${txid}`, { stakeTxid: stakeBond.txid, registrationTxid: txid })
  return { stakeTxid: stakeBond.txid, registrationTxid: txid }
}

/**
 * Build (but do not broadcast) a record that replaces this bridge's endpoint on-chain.
 *
 * It is an ordinary `register` record: same fields, the new endpoint (and optional further
 * endpoints), a new timestamp, and the stake_txid of the bridge's CURRENT stake bond. Coin selection
 * leaves the bond output (stake_txid, output 0) unspent, so the bond keeps counting. No new action
 * name is used, so unmodified bridges read it as a normal registration.
 *
 * @param {object} opts
 * @param {object} opts.config - wif, capabilities, meshId
 * @param {Array<{tx_hash: string, tx_pos: number, value: number, rawHex: string}>} opts.utxos
 * @param {string} opts.stakeTxid - hex txid of the current stake bond
 * @param {string} opts.endpoint
 * @param {string[]} [opts.endpoints]
 * @param {number} [opts.timestamp] - unix seconds (default now)
 * @returns {Promise<{ txHex: string, txid: string, inputs: Array<{txid: string, vout: number}> }>}
 */
export async function buildUpdateEndpointTx ({ config, utxos, stakeTxid, endpoint, endpoints = [], timestamp }) {
  if (!/^[0-9a-f]{64}$/i.test(String(stakeTxid || ''))) {
    throw new Error('The current stake bond txid is unknown. Pass --stake-txid <txid> (the stake_txid of your registration record).')
  }
  const { assertRegistrableEndpoint } = await import('@relay-federation/registry/lib/cbor.js')
  const { buildRegistrationTx } = await import('@relay-federation/registry/lib/registration.js')
  if (!endpoint) throw new Error('No endpoint given.')
  assertRegistrableEndpoint(endpoint)
  for (const ep of endpoints) assertRegistrableEndpoint(ep)

  const bondTxid = stakeTxid.toLowerCase()
  const spendable = utxos.filter(u => !(String(u.tx_hash).toLowerCase() === bondTxid && u.tx_pos === 0))
  if (!spendable.length) {
    throw new Error('No funds besides the stake bond. Fund your bridge first (the bond output is never spent by this command).')
  }

  const { txHex, txid } = await buildRegistrationTx({
    wif: config.wif,
    utxos: spendable,
    endpoint,
    endpoints,
    capabilities: config.capabilities,
    versions: ['1.0'],
    networkVersion: '1.0',
    stakeTxid: new Uint8Array(Buffer.from(bondTxid, 'hex')),
    meshId: config.meshId,
    timestamp
  })
  return { txHex, txid, inputs: spendable.map(u => ({ txid: u.tx_hash, vout: u.tx_pos })) }
}

/**
 * Replace this bridge's on-chain endpoint (see buildUpdateEndpointTx). Public, permanent and fee-paying
 * when broadcast; with broadcast: false it only builds the transaction and returns it.
 *
 * @param {object} opts
 * @param {object} opts.config
 * @param {object} opts.store - open PersistentStore
 * @param {string} opts.stakeTxid - hex txid of the current stake bond
 * @param {string} [opts.endpoint] - overrides the configured primary endpoint
 * @param {string[]} [opts.endpoints] - overrides the configured further endpoints
 * @param {boolean} [opts.broadcast=true]
 * @param {object} [opts.dialPolicy] Tor policy; an onion record is sent only through it
 * @param {function} opts.log
 * @returns {Promise<{ txid: string, txHex: string, broadcast: boolean }>}
 */
// ARC statuses that mean a node really has the tx (same rule as the status server).
const ARC_OK = new Set(['SENT_TO_NETWORK', 'ACCEPTED_BY_NETWORK', 'SEEN_ON_NETWORK', 'MINED'])

/**
 * Submit a raw tx to ARC through Tor only. It never uses a direct connection and never BSV P2P: the first
 * node to see the tx learns where it came from, and for an onion endpoint record that must not be this machine.
 * @param {string} txHex
 * @param {{ torOnlyFetch: Function }} dialPolicy
 */
export async function broadcastOverTor (txHex, dialPolicy) {
  if (!dialPolicy || !dialPolicy.hasTor) throw new Error('This record would tie your onion address to your IP if it were sent directly, and no Tor route is configured (tor.socks). Set tor.socks, or run with --dry-run and send the printed transaction from another machine.')
  const res = await dialPolicy.torOnlyFetch('https://arc.gorillapool.io/v1/tx', {
    method: 'POST', headers: { 'Content-Type': 'application/octet-stream' }, body: Buffer.from(txHex, 'hex'), timeoutMs: 30000
  })
  const d = res.ok ? await res.json().catch(() => null) : null
  if (!d || !ARC_OK.has(d.txStatus)) throw new Error(`ARC did not relay the transaction over Tor (HTTP ${res.status}${d && d.txStatus ? ', ' + d.txStatus : ''})`)
}

export async function runUpdateEndpoint ({ config, store, stakeTxid, endpoint, endpoints, broadcast = true, log, dialPolicy = null, torBroadcast = broadcastOverTor }) {
  const adv = resolveAdvertised(config)
  const primary = endpoint ?? adv.endpoint
  const extra = endpoints ?? adv.endpoints
  log('step', `Pubkey:       ${config.pubkeyHex}`)
  log('step', `New endpoint: ${primary}`)
  if (extra.length) log('step', `Also:         ${extra.join(', ')}`)
  log('step', `Stake bond:   ${stakeTxid || '(unknown)'} (left unspent)`)

  const localUtxos = await store.getUnspentUtxos()
  if (!localUtxos.length) throw new Error('No UTXOs found. Fund your bridge first: relay-bridge fund <rawTxHex>')
  const utxos = []
  for (const u of localUtxos) {
    const rawHex = await store.getTx(u.txid)
    if (!rawHex) { log('step', `Warning: No source tx for UTXO ${u.txid}:${u.vout}, skipping`); continue }
    utxos.push({ tx_hash: u.txid, tx_pos: u.vout, value: u.satoshis, rawHex })
  }
  if (!utxos.length) throw new Error('No usable UTXOs (missing source transactions).')

  const { txHex, txid } = await buildUpdateEndpointTx({ config, utxos, stakeTxid, endpoint: primary, endpoints: extra })
  if (!broadcast) {
    log('done', `Built (not broadcast): txid ${txid}`, { txid })
    return { txid, txHex, broadcast: false }
  }

  // A record that names an onion endpoint must not be sent from this machine over BSV P2P: the first
  // peer to see it would learn the home IP next to the onion address. Over Tor, or not at all.
  if (noDirectP2P(config) || [primary, ...extra].some(e => e && classifyEndpoint(e).kind === 'onion')) {
    log('step', 'Sending the record through Tor (ARC); no direct connection is made')
    try {
      await torBroadcast(txHex, dialPolicy)
    } catch (e) {
      throw new Error(`Not broadcast: ${e.message} Transaction: ${txHex}`)
    }
    log('done', `Endpoint record broadcast over Tor! txid: ${txid}`, { txid })
    return { txid, txHex, broadcast: true }
  }

  const { BSVNodeClient } = await import('./bsv-node-client.js')
  log('step', 'Connecting to BSV network...')
  const bsvNode = new BSVNodeClient()
  let chainTipHeight = 0
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => { bsvNode.disconnect(); reject(new Error('BSV node connection timeout (15s)')) }, 15000)
    bsvNode.on('handshake', ({ startHeight }) => { clearTimeout(timeout); chainTipHeight = startHeight; resolve() })
    bsvNode.on('error', (err) => { clearTimeout(timeout); reject(err) })
    bsvNode.connect()
  })
  log('step', `Syncing headers to ${chainTipHeight}...`)
  await bsvNode.waitForSync(chainTipHeight, 60000)
  try {
    bsvNode.pushTx(txHex)
    log('done', `Endpoint record broadcast! txid: ${txid}`, { txid })
    await new Promise(r => setTimeout(r, 2000))
    return { txid, txHex, broadcast: true }
  } finally {
    bsvNode.disconnect()
  }
}

/**
 * Deregister this bridge from the relay mesh.
 * Builds deregistration tx, broadcasts via BSV P2P.
 *
 * @param {object} opts
 * @param {object} opts.config - Bridge config (wif, pubkeyHex)
 * @param {object} opts.store  - Open PersistentStore instance
 * @param {string} opts.reason - Deregistration reason (default: 'shutdown')
 * @param {function} opts.log  - Logger
 * @returns {object} { txid }
 */
export async function runDeregister ({ config, store, reason = 'shutdown', log, dialPolicy = null, torBroadcast = broadcastOverTor, bsvClientFactory = null }) {
  log('step', `Pubkey: ${config.pubkeyHex}`)
  log('step', `Reason: ${reason}`)

  const { buildDeregistrationTx } = await import('@relay-federation/registry/lib/registration.js')

  // Get UTXOs from local store
  const localUtxos = await store.getUnspentUtxos()

  if (!localUtxos.length) {
    throw new Error('No UTXOs found. Fund your bridge first: relay-bridge fund <rawTxHex>')
  }

  // Map local UTXO format
  const utxos = []
  for (const u of localUtxos) {
    const rawHex = await store.getTx(u.txid)
    if (!rawHex) {
      log('step', `Warning: No source tx for UTXO ${u.txid}:${u.vout}, skipping`)
      continue
    }
    utxos.push({ tx_hash: u.txid, tx_pos: u.vout, value: u.satoshis, rawHex })
  }

  if (!utxos.length) {
    throw new Error('No usable UTXOs (missing source transactions).')
  }

  // Build deregistration tx
  const { txHex, txid } = await buildDeregistrationTx({
    wif: config.wif,
    utxos,
    reason
  })

  await sendTxs([{ label: 'Deregistration', hex: txHex }], { config, dialPolicy, torBroadcast, bsvClientFactory, log })
  log('done', `Deregistration broadcast! txid: ${txid}`, { txid })
  return { txid }
}

/**
 * Fund this bridge by storing a raw transaction's outputs.
 * No BSV P2P needed — just parses the tx and stores matching UTXOs.
 *
 * @param {object} opts
 * @param {object} opts.config - Bridge config (pubkeyHex)
 * @param {object} opts.store  - Open PersistentStore instance
 * @param {string} opts.rawHex - Raw transaction hex
 * @param {function} opts.log  - Logger
 * @returns {object} { stored, balance }
 */
export async function runFund ({ config, store, rawHex, log }) {
  const { pubkeyToHash160, checkTxForWatched } = await import('./output-parser.js')

  const hash160 = pubkeyToHash160(config.pubkeyHex)
  const result = checkTxForWatched(rawHex, new Set([hash160]))

  if (result.matches.length === 0) {
    throw new Error(`No outputs found paying to this bridge address. Bridge hash160: ${hash160}`)
  }

  log('step', `Found ${result.matches.length} output(s) for this bridge`)

  for (const match of result.matches) {
    await store.putUtxo({
      txid: result.txid,
      vout: match.vout,
      satoshis: match.satoshis,
      scriptHex: match.scriptHex,
      address: config.pubkeyHex
    })
    log('step', `UTXO stored: ${result.txid}:${match.vout} (${match.satoshis} sat)`)
  }

  await store.putTx(result.txid, rawHex)
  const balance = await store.getBalance()
  log('done', `Total balance: ${balance} satoshis`, { stored: result.matches.length, balance })

  return { stored: result.matches.length, balance }
}

/**
 * Send BSV from this bridge's wallet to a destination address.
 * Builds a P2PKH tx, broadcasts via BSV P2P.
 *
 * @param {object} opts
 * @param {object} opts.config - Bridge config (wif, pubkeyHex)
 * @param {object} opts.store  - Open PersistentStore instance
 * @param {string} opts.toAddress - Destination BSV address
 * @param {number} opts.amount - Amount in satoshis to send
 * @param {function} opts.log  - Logger
 * @returns {object} { txid, sent, change }
 */
export async function runSend ({ config, store, toAddress, amount, log, dialPolicy = null, torBroadcast = broadcastOverTor, bsvClientFactory = null }) {
  const { Transaction, P2PKH, PrivateKey, SatoshisPerKilobyte } = await import('@bsv/sdk')

  if (!toAddress || typeof toAddress !== 'string') {
    throw new Error('Destination address is required.')
  }
  if (!amount || amount < 546) {
    throw new Error('Amount must be at least 546 satoshis (dust limit).')
  }

  // Get UTXOs from local store
  const localUtxos = await store.getUnspentUtxos()
  if (!localUtxos.length) {
    throw new Error('No UTXOs available. Wallet is empty.')
  }

  // Map local UTXO format and gather enough to cover amount + fee
  const utxos = []
  let gathered = 0
  for (const u of localUtxos) {
    const rawHex = await store.getTx(u.txid)
    if (!rawHex) continue
    utxos.push({ tx_hash: u.txid, tx_pos: u.vout, value: u.satoshis, rawHex })
    gathered += u.satoshis
    if (gathered >= amount + 1000) break // rough fee estimate
  }

  if (gathered < amount + 546) {
    throw new Error(`Insufficient funds. Have ${gathered} sats, need ${amount} + fee.`)
  }

  log('step', `Sending ${amount} sats to ${toAddress}`)

  const privateKey = PrivateKey.fromWif(config.wif)
  const selfAddress = privateKey.toPublicKey().toAddress()
  const p2pkh = new P2PKH()
  const selfLockingScript = p2pkh.lock(selfAddress)

  const tx = new Transaction()

  for (const utxo of utxos) {
    const sourceTransaction = Transaction.fromHex(utxo.rawHex)
    tx.addInput({
      sourceTransaction,
      sourceOutputIndex: utxo.tx_pos,
      unlockingScriptTemplate: p2pkh.unlock(
        privateKey,
        'all',
        false,
        utxo.value,
        selfLockingScript
      )
    })
  }

  // Output 0: payment to destination
  tx.addOutput({
    lockingScript: p2pkh.lock(toAddress),
    satoshis: amount
  })

  // Output 1: change back to self
  tx.addOutput({
    lockingScript: p2pkh.lock(selfAddress),
    change: true
  })

  await tx.fee(new SatoshisPerKilobyte(1000))
  await tx.sign()

  const txHex = tx.toHex()
  const txid = tx.id('hex')

  // An onion identity goes through Tor (ARC) or is refused with the hex printed; others over BSV P2P.
  // UTXOs are marked spent only after the send was accepted.
  await sendTxs([{ label: 'Payment', hex: txHex }], { config, dialPolicy, torBroadcast, bsvClientFactory, log })
  log('step', `Broadcast pushed: ${txid}`)

  for (const utxo of utxos) {
    await store.spendUtxo(utxo.tx_hash, utxo.tx_pos)
  }
  await store.putTx(txid, txHex)
  const parsedTx = Transaction.fromHex(txHex)
  const changeOutput = parsedTx.outputs[1]
  if (changeOutput && changeOutput.satoshis > 0) {
    const { pubkeyToHash160, checkTxForWatched } = await import('./output-parser.js')
    const hash160 = pubkeyToHash160(config.pubkeyHex)
    const result = checkTxForWatched(txHex, new Set([hash160]))
    for (const match of result.matches) {
      await store.putUtxo({
        txid,
        vout: match.vout,
        satoshis: match.satoshis,
        scriptHex: match.scriptHex,
        address: config.pubkeyHex
      })
    }
  }

  const balance = await store.getBalance()
  log('done', `Sent ${amount} sats to ${toAddress}. Remaining balance: ${balance} sats`, { txid, sent: amount, balance })

  return { txid, sent: amount, balance }
}

/**
 * Publish a reachability manifest on-chain (censorship-resistant service discovery). The signed manifest
 * `token` is minted ELSEWHERE with the pinned issuer key (the companion wallet reachability-mint tool) — this only
 * funds/signs/broadcasts a tx carrying it, with the bridge's OWN key. Writes two OP_RETURN outputs: a
 * TKRM1 carrier of the token + the constant TKRMREG1 discovery marker (byte-identical to the companion wallet
 * reachability_publish.py), so a client finds it via one script-hash query and verifies it against the
 * pinned issuer key. NOTE: this is NOT the bridge beacon — different marker, no beacon dust.
 *
 * @param {object} opts
 * @param {object} opts.config - Bridge config (wif, pubkeyHex, dataDir)
 * @param {object} opts.store  - Open PersistentStore instance
 * @param {string} opts.token  - signed manifest token "<base64url-payload>.<der-sig-hex>"
 * @param {function} opts.log  - Logger
 * @returns {object} { txid, markerScriptHash }
 */
export async function runPublishReachability ({ config, store, token, log, dialPolicy = null, torBroadcast = broadcastOverTor, bsvClientFactory = null }) {
  if (!token || typeof token !== 'string' || !token.includes('.')) {
    throw new Error('reachability token required (mint it with the companion wallet reachability-mint tool)')
  }

  const { buildReachabilityTx, registryMarkerScriptHash, recordPublishedToken } =
    await import('@relay-federation/registry/lib/reachability.js')
  const { Transaction } = await import('@bsv/sdk')

  // Gather funding UTXOs from the local store (same as runSend/runRegister)
  const localUtxos = await store.getUnspentUtxos()
  if (!localUtxos.length) {
    throw new Error('No UTXOs found. Fund your bridge first: relay-bridge fund <rawTxHex>')
  }
  const utxos = []
  for (const u of localUtxos) {
    const rawHex = await store.getTx(u.txid)
    if (!rawHex) {
      log('step', `Warning: No source tx for UTXO ${u.txid}:${u.vout}, skipping`)
      continue
    }
    utxos.push({ tx_hash: u.txid, tx_pos: u.vout, value: u.satoshis, rawHex })
  }
  if (!utxos.length) throw new Error('No usable UTXOs (missing source transactions).')

  log('step', 'Building reachability publish tx (TKRM1 carrier + TKRMREG1 marker)...')
  const { txHex, txid } = await buildReachabilityTx({ wif: config.wif, utxos, token })
  const markerScriptHash = registryMarkerScriptHash()

  // Broadcast: over Tor only for an onion identity, otherwise BSV P2P (mirror runSend). pushTx does not
  // confirm miner acceptance; settle briefly and DO NOT blind-retry (a resend double-publishes --
  // select_current tolerates duplicates by seq but wastes fees).
  await sendTxs([{ label: 'Reachability manifest', hex: txHex }], { config, dialPolicy, torBroadcast, bsvClientFactory, log })
  log('step', `Broadcast pushed: ${txid}`)
  {
    // Mark spent + store change (mirror runSend); outputs are carrier(0), marker(1), change(2)
    for (const utxo of utxos) await store.spendUtxo(utxo.tx_hash, utxo.tx_pos)
    await store.putTx(txid, txHex)
    const parsed = Transaction.fromHex(txHex)
    const changeOutput = parsed.outputs[2]
    if (changeOutput && changeOutput.satoshis > 0) {
      const { pubkeyToHash160, checkTxForWatched } = await import('./output-parser.js')
      const hash160 = pubkeyToHash160(config.pubkeyHex)
      const result = checkTxForWatched(txHex, new Set([hash160]))
      for (const match of result.matches) {
        await store.putUtxo({
          txid, vout: match.vout, satoshis: match.satoshis, scriptHex: match.scriptHex, address: config.pubkeyHex
        })
      }
    }

    // Remember what we published so a client can fetch it over GET /reachability.
    await recordPublishedToken(store, token, txid)

    log('done', `Reachability manifest published! txid: ${txid}`, { txid, markerScriptHash })
    return { txid, markerScriptHash }
  }
}
