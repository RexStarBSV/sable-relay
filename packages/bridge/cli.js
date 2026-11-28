#!/usr/bin/env node

// Web Crypto polyfill must load before @bsv/sdk — see crypto-polyfill.js (issue #8)
import './crypto-polyfill.js'
import { join } from 'node:path'
import { fetchRawTx } from './lib/fetch-raw-tx.js'
import { initConfig, loadConfig, configExists, defaultConfigDir } from './lib/config.js'
import { PeerManager } from './lib/peer-manager.js'
import { HeaderRelay } from './lib/header-relay.js'
import { TxRelay } from './lib/tx-relay.js'
import { MeshConfirmResponder } from './lib/tx-confirm-responder.js'
import { DataRelay } from './lib/data-relay.js'
import { StatusServer, RESTRICTED_WALLET_ROUTES } from './lib/status-server.js'
import { createIdentityAnswer } from './lib/identity.js'
import { parseFlags, applyModeDefaults, warnOnModeMismatch, resolveLeafMode } from './lib/personal-mode.js'
import { buildNotRegisteredError, shouldRemind } from './lib/registration-notice.js'
import { loadRegistry, saveRegistry } from './lib/registry-store.js'
import { isPublicEndpoint } from './lib/ip-diversity.js'
import { createDialPolicy, installProviderFetch } from './lib/dial-policy.js'
import { feedP2PTxs } from './lib/p2p-mesh-feed.js'
import { resolveDnsaddrSetting } from './lib/teranode-dnsaddr.js'
import { resolveAllTor } from './lib/all-tor.js'
import { p2pHeaderStatus } from './lib/header-source.js'
import { resolveUpstream } from './lib/broadcast-core.js'

import { DialBackoff } from './lib/dial-backoff.js'
import { classifyEndpoint } from './lib/endpoint-util.js'
import { latestPerKey, recordEndpoints } from './lib/registry-order.js'
import { acceptRecordVerified } from './lib/registry-verify.js'
import { TokenBucket, allowPerKey } from './lib/rate-limit.js'
// network.js import removed — register/deregister now use local UTXOs + P2P broadcast

const command = process.argv[2]

/**
 * Scan historical beacon registrations on startup.
 * Fetches beacon address history from WhatsOnChain and parses each tx
 * to populate the registeredPubkeys Set with all valid registrations.
 *
 * @param {Set<string>} registeredPubkeys - Set to populate with registered pubkeys
 * @param {string} selfPubkey - Our own pubkey (skip self-registration)
 */
/**
 * Fetch beacon address history from multiple providers.
 * Tries GorillaPool first, falls back to WoC.
 * @param {string} beaconAddress
 * @returns {Promise<string[]>} Array of txids
 */
async function fetchBeaconHistory (beaconAddress, { store } = {}) {
  // Provider 0: our own bridge store (SELF-SOURCED). The beacon address is watched, and beacon
  // outputs are unspendable (no private key) → local unspent UTXOs at the address = full history.
  // Empty on a cold first start (nothing watched yet) → falls through to GorillaPool/WoC.
  try {
    if (store && typeof store.getUnspentByAddress === 'function') {
      const utxos = await store.getUnspentByAddress(beaconAddress)
      const txids = [...new Set((utxos || []).map(u => u.txid).filter(Boolean))]
      if (txids.length > 0) {
        console.log(`  Beacon backfill: local store returned ${txids.length} txids (self-sourced)`)
        return txids
      }
    }
  } catch {}

  // Provider 1: GorillaPool ordinals — unspent outputs at beacon address
  // Beacon outputs are unspendable (no private key), so unspent = full history
  try {
    const gpResp = await fetch(
      `https://ordinals.gorillapool.io/api/txos/address/${beaconAddress}/unspent`,
      { signal: AbortSignal.timeout(15000) }
    )
    if (gpResp.ok) {
      const gpData = await gpResp.json()
      if (Array.isArray(gpData) && gpData.length > 0) {
        console.log(`  Beacon backfill: GorillaPool returned ${gpData.length} UTXOs`)
        return gpData.map(u => u.txid).filter(Boolean)
      }
    }
  } catch {}

  // Provider 2: WoC — confirmed history (last resort)
  try {
    const wocResp = await fetch(
      `https://api.whatsonchain.com/v1/bsv/main/address/${beaconAddress}/confirmed/history`,
      { signal: AbortSignal.timeout(30000) }
    )
    if (wocResp.ok) {
      const data = await wocResp.json()
      const history = Array.isArray(data) ? data : (data.result || [])
      if (history.length > 0) {
        console.log(`  Beacon backfill: WoC returned ${history.length} transactions`)
        return history.sort((a, b) => (a.height || 0) - (b.height || 0)).map(h => h.tx_hash).filter(Boolean)
      }
    }
  } catch {}

  return []
}

/**
 * Scan historical beacon registrations on startup.
 * Fetches beacon address history from GorillaPool/WoC and parses each tx
 * to populate the registeredPubkeys Set with all valid registrations.
 * Returns discovered peers with endpoints for zero-config mesh bootstrap.
 *
 * @param {Set<string>} registeredPubkeys - Set to populate with registered pubkeys
 * @param {string} selfPubkey - Our own pubkey (skip self-registration)
 * @returns {Promise<Array<{pubkeyHex: string, endpoint: string}>>} Discovered peers
 */
async function backfillBeaconRegistry (registeredPubkeys, selfPubkey, sources = {}, selfStatus = null) {
  const { BEACON_ADDRESS, PROTOCOL_PREFIX } = await import('@relay-federation/common/protocol')
  const { extractOpReturnData, decodePayload } = await import('@relay-federation/registry/lib/cbor.js')
  const { Transaction } = await import('@bsv/sdk')

  console.log(`  Beacon backfill: scanning ${BEACON_ADDRESS}...`)
  const discoveredPeers = []
  // Self-sourced raw-tx reads (local store/P2P) need no remote rate-limit; only throttle when
  // we may be hitting WoC (no local store available).
  const remoteThrottle = !sources.store

  try {
    const txids = await fetchBeaconHistory(BEACON_ADDRESS, sources)
    if (txids.length === 0) {
      console.log(`  Beacon backfill: no history found`)
      return discoveredPeers
    }

    // Collect every decoded record, then pick the latest per key by timestamp (not by read order).
    const records = []
    let skipped = 0
    const rejectedReasons = {}
    const unknownKeys = new Set() // a record whose parent could not be fetched: that key's state is unknown for now

    for (const txid of txids) {
      try {
        // Rate limit to avoid throttling (only on the remote/WoC path)
        if (remoteThrottle) await new Promise(r => setTimeout(r, 100))

        const rawHex = await fetchRawTx(txid, sources)
        if (!rawHex) { skipped++; continue }

        const tx = Transaction.fromHex(rawHex)

        // Find OP_RETURN output
        const opReturnOutput = tx.outputs.find(out =>
          out.satoshis === 0 && out.lockingScript.toHex().startsWith('006a')
        )
        if (!opReturnOutput) { skipped++; continue }

        const { prefix, cborBytes } = extractOpReturnData(opReturnOutput.lockingScript)
        if (prefix !== PROTOCOL_PREFIX) { skipped++; continue }

        const entry = decodePayload(cborBytes)
        if (!entry || !entry.pubkey) { skipped++; continue }
        // The record must be signed by the key it names (the spent output is P2PKH to that key and the script
        // validates), and not dated far ahead (lib/registry-verify.js). With no source output it does not count.
        const verdict = await acceptRecordVerified(tx, entry, (id) => fetchRawTx(id, { ...sources, strict: true }))
        if (verdict.reason === 'unavailable') { skipped++; unknownKeys.add(Buffer.from(entry.pubkey).toString('hex')); continue }
        if (!verdict.ok) { skipped++; rejectedReasons[verdict.reason] = (rejectedReasons[verdict.reason] || 0) + 1; continue }

        records.push({ pubHex: Buffer.from(entry.pubkey).toString('hex'), entry, txid })
      } catch {
        skipped++
      }
    }

    // Never fall back to an older record for a key whose newer record could not be checked: leave the key
    // out of this pass entirely (its previous state stays as it was); the next backfill tries again.
    if (unknownKeys.size) {
      for (let i = records.length - 1; i >= 0; i--) if (unknownKeys.has(records[i].pubHex)) records.splice(i, 1)
      console.log(`  Beacon backfill: ${unknownKeys.size} key(s) left unchanged, a record could not be verified (explorer unavailable); will retry on the next scan`)
    }

    let registered = 0
    let deregistered = 0
    const peerEndpoints = new Map() // pubkey → { endpoint, endpoints }
    for (const [pubHex, { entry, txid }] of latestPerKey(records)) {
      if (pubHex === selfPubkey) {
        // Track our OWN registration state on-chain (latest record wins) so the bridge can report
        // whether its beacon is registered. Self is still kept out of registeredPubkeys discovery
        // below (we always trust self locally).
        if (selfStatus) {
          if (entry.action === 'register') {
            selfStatus.registered = true
            selfStatus.registrationTxid = txid
            if (entry.endpoint) selfStatus.endpoint = entry.endpoint
            selfStatus.endpoints = recordEndpoints(entry)
            selfStatus.stakeTxid = entry.stake_txid ? Buffer.from(entry.stake_txid).toString('hex') : null
          } else if (entry.action === 'deregister') {
            selfStatus.registered = false
            selfStatus.registrationTxid = null
          }
        }
        continue
      }
      if (entry.action === 'register') {
        registeredPubkeys.add(pubHex)
        if (entry.endpoint) peerEndpoints.set(pubHex, { endpoint: entry.endpoint, endpoints: recordEndpoints(entry) })
        registered++
      } else if (entry.action === 'deregister') {
        registeredPubkeys.delete(pubHex)
        peerEndpoints.delete(pubHex)
        deregistered++
      }
    }

    // Build discovered peers list from active registrations
    for (const [pubkeyHex, { endpoint, endpoints }] of peerEndpoints) {
      if (registeredPubkeys.has(pubkeyHex)) {
        discoveredPeers.push({ pubkeyHex, endpoint, ...(endpoints.length ? { endpoints } : {}) })
      }
    }

    console.log(`  Beacon backfill: +${registered} registered, -${deregistered} deregistered, ${skipped} skipped`)
    if (Object.keys(rejectedReasons).length) console.log(`  Beacon backfill: records refused by the signature check: ${JSON.stringify(rejectedReasons)}`)
    console.log(`  Registry: ${registeredPubkeys.size} trusted pubkeys after backfill`)
    if (selfStatus) {
      selfStatus.checkedAt = Date.now()
      console.log(`  Self beacon: ${selfStatus.registered ? `REGISTERED (tx ${String(selfStatus.registrationTxid).slice(0, 12)}...)` : 'NOT registered on-chain — run `relay-bridge register`'}`)
    }
    if (discoveredPeers.length > 0) {
      console.log(`  Discovered ${discoveredPeers.length} peer endpoint(s) from on-chain registry`)
    }
  } catch (err) {
    console.log(`  Beacon backfill failed: ${err.message}`)
  }

  return discoveredPeers
}

switch (command) {
  case 'init':
    await cmdInit()
    break
  case 'register':
    await cmdRegister()
    break
  case 'start':
    await cmdStart()
    break
  case 'status':
    await cmdStatus()
    break
  case 'fund':
    await cmdFund()
    break
  case 'deregister':
    await cmdDeregister()
    break
  case 'update-endpoint':
    await cmdUpdateEndpoint()
    break
  case 'check-endpoint':
    await cmdCheckEndpoint()
    break
  case 'secret':
    await cmdSecret()
    break
  case 'backfill':
    await cmdBackfill()
    break
  case 'publish-reachability':
    await cmdPublishReachability()
    break
  default:
    console.log('relay-bridge — Federated SPV relay mesh bridge\n')
    console.log('Commands:')
    console.log('  init        Generate bridge identity and config')
    console.log('  register    Register this bridge on-chain')
    console.log('  start       Start the bridge server')
    console.log('  status      Show running bridge status')
    console.log('  fund        Import a funding transaction (raw hex)')
    console.log('  deregister  Deregister this bridge from the mesh')
    console.log('  check-endpoint   Prove each advertised endpoint leads to this bridge (onion via Tor) [ws://url ...]')
    console.log('  update-endpoint  Replace the on-chain endpoint, reusing the stake bond [--dry-run] [--stake-txid <txid>] [--endpoint <url>]')
    console.log('  publish-reachability  Publish a signed reachability manifest token on-chain (TKRM1)')
    console.log('  secret      Show your operator secret for dashboard login')
    console.log('  backfill    Scan historical blocks for inscriptions/tokens')
    console.log('')
    console.log('Usage: relay-bridge <command> [options]')
    process.exit(command ? 1 : 0)
}

async function prompt (question, defaultValue) {
  const { createInterface } = await import('node:readline')
  const rl = createInterface({ input: process.stdin, output: process.stdout })
  return new Promise(resolve => {
    const suffix = defaultValue ? ` (${defaultValue})` : ''
    rl.question(`${question}${suffix}: `, answer => {
      rl.close()
      resolve(answer.trim() || defaultValue || '')
    })
  })
}

async function cmdInit () {
  const dir = defaultConfigDir()

  if (await configExists(dir)) {
    console.log(`Config already exists at ${dir}/config.json`)
    console.log('To re-initialize, delete the existing config first.')
    process.exit(1)
  }

  // The public address is looked up only with --public (it asks an outside service). Without it
  // nothing leaves the machine and the bridge starts as a leaf until an endpoint is set.
  const lookupPublicIp = process.argv.slice(3).includes('--public')
  let publicIp = null
  if (lookupPublicIp) {
    try {
      const res = await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(5000) })
      if (res.ok) publicIp = (await res.json()).ip
    } catch {}
  }
  const defaultName = publicIp ? 'bridge-' + publicIp.split('.').pop() : 'my-bridge'

  const name = await prompt('Bridge name', defaultName)

  const config = await initConfig(dir, { name, ip: publicIp, lookupPublicIp: false })

  console.log('Bridge initialized!\n')
  console.log(`  Name:     ${config.name}`)
  console.log(`  Config:   ${dir}/config.json`)
  console.log(`  Endpoint: ${config.endpoint}`)
  console.log(`  Pubkey:   ${config.pubkeyHex}`)
  console.log(`  Address:  ${config.address}`)
  console.log(`  Secret:   ${config.statusSecret}`)
  console.log('')
  console.log('  Save your operator secret! You need it to log into the dashboard.')
  console.log('')
  console.log('Next steps:')
  console.log(`  1. Fund your bridge:  send BSV to ${config.address}`)
  console.log('  2. Import funding tx: relay-bridge fund <rawTxHex>')
  console.log('  3. Register on-chain: relay-bridge register')
  console.log('  4. Start your bridge: relay-bridge start')
  console.log('')
  if (!publicIp) {
    console.log('  No public address was looked up (use "relay-bridge init --public" for that). Until you set a')
    console.log('  real endpoint in config.json the bridge runs as a leaf: it dials out and advertises nothing.')
  }
  console.log('  Your bridge will discover the mesh automatically from the blockchain.')
  console.log(`  Dashboard: http://<your-ip>:${config.statusPort || 9333}`)
}

async function cmdSecret () {
  const dir = defaultConfigDir()

  if (!(await configExists(dir))) {
    console.log('No config found. Run: relay-bridge init')
    process.exit(1)
  }

  const config = await loadConfig(dir)

  if (!config.statusSecret) {
    console.log('No operator secret found in config.')
    console.log('Add "statusSecret" to your config.json or re-initialize.')
    process.exit(1)
  }

  console.log(`Operator secret: ${config.statusSecret}`)
  console.log('')
  console.log('Use this to log into the dashboard operator panel.')
}

async function cmdBackfill () {
  const dir = defaultConfigDir()

  if (!(await configExists(dir))) {
    console.log('No config found. Run: relay-bridge init')
    process.exit(1)
  }

  const config = await loadConfig(dir)
  dialPolicyForCommand(config) // under tor.dial "all" every fetch below goes through Tor
  const { PersistentStore } = await import('./lib/persistent-store.js')
  const { parseTx } = await import('./lib/output-parser.js')

  const dataDir = config.dataDir || join(dir, 'data')
  const store = new PersistentStore(dataDir)
  await store.open()

  // Parse CLI args: --from=HEIGHT --to=HEIGHT
  const args = {}
  for (const arg of process.argv.slice(3)) {
    const [k, v] = arg.replace(/^--/, '').split('=')
    if (k && v) args[k] = v
  }

  const fromHeight = parseInt(args.from || '800000', 10)
  const toHeight = args.to === 'latest' || !args.to ? null : parseInt(args.to, 10)
  const resumeHeight = await store.getMeta('backfill_height', null)
  const startHeight = resumeHeight ? resumeHeight + 1 : fromHeight

  console.log(`Backfill: scanning from block ${startHeight}${toHeight ? ' to ' + toHeight : ' to tip'}`)
  if (resumeHeight) console.log(`  Resuming from height ${resumeHeight + 1}`)

  let indexed = 0
  let blocksScanned = 0
  let height = startHeight

  try {
    while (true) {
      // Get block hash for this height
      const hashResp = await fetch(`https://api.whatsonchain.com/v1/bsv/main/block/height/${height}`)
      if (!hashResp.ok) {
        if (hashResp.status === 404) {
          console.log(`  Height ${height} not found — reached chain tip`)
          break
        }
        console.log(`  WoC error at height ${height}: ${hashResp.status}, retrying in 5s...`)
        await new Promise(r => setTimeout(r, 5000))
        continue
      }
      const blockInfo = await hashResp.json()
      const blockHash = blockInfo.hash || blockInfo
      const blockTime = blockInfo.time || 0

      // Get block txid list
      await new Promise(r => setTimeout(r, 350)) // rate limit
      const txListResp = await fetch(`https://api.whatsonchain.com/v1/bsv/main/block/${blockHash}/page/1`)
      if (!txListResp.ok) {
        console.log(`  Failed to get tx list for block ${height}, skipping`)
        height++
        continue
      }
      const txids = await txListResp.json()

      // For each txid, check if already applied, then fetch + parse
      for (const txid of txids) {
        // Idempotency: skip if already processed
        const applied = await store.getMeta(`applied!${txid}`, null)
        if (applied) continue

        // Check if we already have this tx
        let rawHex = await store.getTx(txid)
        if (!rawHex) {
          await new Promise(r => setTimeout(r, 350)) // rate limit
          const txResp = await fetch(`https://api.whatsonchain.com/v1/bsv/main/tx/${txid}/hex`)
          if (!txResp.ok) continue
          rawHex = await txResp.text()
          await store.putTx(txid, rawHex)
        }

        // Parse and check for inscriptions/BSV-20
        const parsed = parseTx(rawHex)
        let hasInterest = false

        for (const output of parsed.outputs) {
          if (output.type === 'ordinal' && output.parsed) {
            await store.putInscription({
              txid,
              vout: output.vout,
              contentType: output.parsed.contentType || null,
              contentSize: output.parsed.content ? output.parsed.content.length / 2 : 0,
              content: output.parsed.content || null,
              isBsv20: output.parsed.isBsv20 || false,
              bsv20: output.parsed.bsv20 || null,
              timestamp: (blockTime || 0) * 1000,
              address: output.hash160 || null
            })
            indexed++
            hasInterest = true
          }
        }

        // Mark tx as confirmed (trusting WoC block placement)
        await store.updateTxStatus(txid, 'confirmed', { blockHash, height, source: 'backfill' })
        await store.putMeta(`applied!${txid}`, { height, blockHash })
      }

      await store.putMeta('backfill_height', height)
      blocksScanned++

      if (blocksScanned % 100 === 0) {
        console.log(`  Block ${height} — ${blocksScanned} scanned, ${indexed} inscriptions indexed`)
      }

      if (toHeight && height >= toHeight) break
      height++
    }
  } catch (err) {
    console.log(`  Backfill error at height ${height}: ${err.message}`)
    console.log(`  Progress saved — resume with: relay-bridge backfill`)
  } finally {
    await store.close()
  }

  console.log(`Backfill complete: ${blocksScanned} blocks scanned, ${indexed} inscriptions indexed`)
}

async function cmdRegister () {
  const dir = defaultConfigDir()

  if (!(await configExists(dir))) {
    console.log('No config found. Run: relay-bridge init')
    process.exit(1)
  }

  const config = await loadConfig(dir)

  if (config.leafMode === true) {
    console.log('Note: leafMode is on. Registering publishes config.endpoint on-chain permanently; leaf mode only stops advertising it at runtime.')
  }

  if (config.endpoint === 'wss://your-bridge.example.com:8333') {
    console.log('Error: Update your endpoint in config.json before registering.')
    process.exit(1)
  }

  const { PersistentStore } = await import('./lib/persistent-store.js')
  const { runRegister } = await import('./lib/actions.js')

  const dataDir = config.dataDir || join(dir, 'data')
  const store = new PersistentStore(dataDir)
  await store.open()

  console.log('Registration details:\n')

  try {
    const result = await runRegister({
      config,
      store,
      dialPolicy: dialPolicyForCommand(config),
      log: (type, msg) => console.log(type === 'done' ? msg : `  ${msg}`)
    })
    console.log('')
    console.log('Your bridge will appear in peer lists on next scan cycle.')
  } catch (err) {
    console.log(`Registration failed: ${err.message}`)
    await store.close()
    process.exit(1)
  }

  await store.close()
}

// Tor policy for a one-shot command (register, deregister, update-endpoint, publish-reachability): an onion
// identity's transactions go out through it, or not at all.
function dialPolicyForCommand (config) {
  try {
    const dp = createDialPolicy(config.tor || {})
    installProviderFetch(dp)
    return dp
  } catch (e) {
    console.log(`ERROR: ${e.message}`)
    process.exit(1)
  }
}

// relay-bridge check-endpoint [ws://url ...]
// Dials each advertised endpoint of this bridge (config.endpoint, config.endpoints, onion.hostnameFile),
// or the ones given, and proves the address leads to this bridge by checking the signature on the
// challenge answer. An onion goes through Tor (tor.socks). Exit code 1 if any check fails.
async function cmdCheckEndpoint () {
  const dir = defaultConfigDir()
  if (!(await configExists(dir))) {
    console.log('No config found. Run: relay-bridge init')
    process.exit(1)
  }
  const config = await loadConfig(dir)
  const { resolveAdvertised } = await import('./lib/endpoint-util.js')
  const { checkEndpoint } = await import('./lib/check-endpoint.js')
  const given = process.argv.slice(3).filter(a => a.startsWith('ws://') || a.startsWith('wss://'))
  const adv = resolveAdvertised(config)
  for (const w of adv.warnings) console.log(`[WARN] ${w}`)
  const targets = given.length ? given : [adv.endpoint, ...adv.endpoints].filter(Boolean)
  if (!targets.length) {
    console.log('No endpoint to check. Set "endpoint", "endpoints" or onion.hostnameFile in config.json, or pass ws://... urls.')
    process.exit(1)
  }
  let dialPolicy
  try { dialPolicy = createDialPolicy(config.tor || {}); installProviderFetch(dialPolicy) } catch (e) { console.log(`ERROR: ${e.message}`); process.exit(1) }
  let failed = 0
  for (const ep of targets) {
    const r = await checkEndpoint(ep, { pubkeyHex: config.pubkeyHex, dialPolicy })
    if (r.ok) console.log(`OK    ${ep}  (answers with this bridge's key, ${r.ms} ms)`)
    else { failed++; console.log(`FAIL  ${ep}  ${r.error}`) }
  }
  process.exit(failed ? 1 : 0)
}

function flagValue (name) {
  const i = process.argv.indexOf(name)
  return i > 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : null
}

// relay-bridge update-endpoint [--dry-run] [--stake-txid <txid>] [--endpoint <ws url>]
// Writes a normal register record with the new endpoint (and config.endpoints / onion.hostnameFile),
// reusing the existing stake bond. Public, permanent and fee-paying unless --dry-run.
async function cmdUpdateEndpoint () {
  const dir = defaultConfigDir()
  if (!(await configExists(dir))) {
    console.log('No config found. Run: relay-bridge init')
    process.exit(1)
  }
  const config = await loadConfig(dir)
  const dryRun = process.argv.includes('--dry-run')
  let dialPolicy
  try { dialPolicy = createDialPolicy(config.tor || {}); installProviderFetch(dialPolicy) } catch (e) { console.log(`ERROR: ${e.message}`); process.exit(1) }
  const { PersistentStore } = await import('./lib/persistent-store.js')
  const { runUpdateEndpoint } = await import('./lib/actions.js')
  const store = new PersistentStore(config.dataDir || join(dir, 'data'))
  await store.open()
  try {
    let stakeTxid = flagValue('--stake-txid')
    if (!stakeTxid) {
      console.log('Looking up your current registration record for its stake bond...')
      const own = { registered: false, stakeTxid: null }
      await backfillBeaconRegistry(new Set(), config.pubkeyHex, { store }, own)
      if (!own.registered) throw new Error('No registration record of this key was found. Use "relay-bridge register" first, or pass --stake-txid.')
      stakeTxid = own.stakeTxid
    }
    await runUpdateEndpoint({
      config,
      store,
      stakeTxid,
      endpoint: flagValue('--endpoint') || undefined,
      broadcast: !dryRun,
      dialPolicy,
      log: (type, msg) => console.log(type === 'done' ? msg : `  ${msg}`)
    })
    if (dryRun) console.log('Dry run: nothing was broadcast.')
  } catch (err) {
    console.log(`update-endpoint failed: ${err.message}`)
    await store.close()
    process.exit(1)
  }
  await store.close()
}

async function cmdStart () {
  const dir = defaultConfigDir()

  if (!(await configExists(dir))) {
    console.log('No config found. Run: relay-bridge init')
    process.exit(1)
  }

  const rawConfig = await loadConfig(dir)
  const rawPeerArg = process.argv[3] // optional: ws://host:port
  const peerArg = (rawPeerArg && !rawPeerArg.startsWith('-')) ? rawPeerArg : null

  // ── Personal mode (g-192) ─────────────────────────────────
  // --personal flag (or config.personal: true) runs an outbound-only bridge:
  // gossip listener disabled + status server bound to localhost. Defaults live
  // in lib/personal-mode.js so PeerManager + StatusServer stay dumb executors.
  const flags = parseFlags(process.argv.slice(3))
  const isPersonal = flags.personal || rawConfig.personal === true
  warnOnModeMismatch(rawConfig)
  const config = applyModeDefaults(rawConfig, isPersonal)
  if (isPersonal) {
    console.log('[PERSONAL] Personal Bridge mode — gossip listener disabled, status bound to localhost')
  }
  const leafMode = resolveLeafMode(config)
  for (const w of leafMode.warnings) console.log(`[WARN] ${w}`)
  if (leafMode.startupError) {
    console.error(`ERROR: ${leafMode.startupError}`)
    process.exit(1)
  }
  for (const w of leafMode.securityWarnings) console.error(`[SECURITY WARNING] ${w}`)
  if (leafMode.leaf) {
    console.log(`[LEAF] Leaf mode${leafMode.auto ? ' (automatic: no usable endpoint is configured)' : ''} — outbound only: no inbound listener, no advertised endpoint, no public-IP lookup`)
  } else if (leafMode.onionOnly) {
    console.log('[ONION] Onion-only endpoint — BSV P2P inbound off and no public address advertised unless p2p.inbound / p2p.advertiseIp say otherwise')
  }

  // ── Tor / dial policy (config.tor, all optional) ───────────
  // tor.socks enables onion dials; tor.dial "all" sends every mesh dial and mesh HTTP read through
  // Tor; "off" never uses it. An onion endpoint is never given to the OS resolver.
  let dialPolicy
  try {
    dialPolicy = createDialPolicy(config.tor || {}, { log: (m) => console.log(`[dial] ${m}`) })
    installProviderFetch(dialPolicy)
  } catch (e) {
    console.error(`ERROR: ${e.message}`)
    process.exit(1)
  }
  if (dialPolicy.hasTor) {
    console.log(`[TOR] mesh dials via Tor: ${dialPolicy.mode === 'all' ? 'all' : 'onion endpoints only'}`)
  }
  // ── All-Tor / BSV P2P switch (config.allTor, config.p2p.enabled; lib/all-tor.js) ──
  const modes = resolveAllTor(config)
  if (modes.allTor && !(dialPolicy.hasTor && dialPolicy.mode === 'all')) {
    console.error('ERROR: allTor needs tor.socks and tor.dial "all"; the dial policy has no Tor route')
    process.exit(1)
  }
  // Mesh HTTP reads of onion hosts that were refused (peer did not map the status port) are cached.
  const httpBackoff = new DialBackoff({ minMs: 30 * 60 * 1000 })

  // ── 1. Open persistent store ──────────────────────────────
  const { PersistentStore } = await import('./lib/persistent-store.js')
  const { PrivateKey } = await import('@bsv/sdk')

  const dataDir = config.dataDir || join(dir, 'data')
  const store = new PersistentStore(dataDir, {
    txsMaxBytes: config.txsMaxBytes,
    txsMaxCount: config.txsMaxCount,
    txConfirmedGraceMs: config.txConfirmedGraceMs,
    txUnconfirmedMaxAgeMs: config.txUnconfirmedMaxAgeMs
  })
  await store.open()
  console.log(`Database opened: ${dataDir}`)
  const pruneTxBodies = () => store.pruneTxBodies().catch(err => console.error('[tx-store] prune failed:', err && err.message))
  await pruneTxBodies()
  const txPruneTimer = setInterval(pruneTxBodies, 3600000)
  if (txPruneTimer.unref) txPruneTimer.unref()

  // Load persisted balance
  const balance = await store.getBalance()
  if (balance > 0) {
    console.log(`  Wallet balance: ${balance} satoshis`)
  }

  // ── 2. Core components ────────────────────────────────────
  const peerManager = new PeerManager()
  peerManager.setDialOptions({ agentFor: dialPolicy.agentFor, hasTor: dialPolicy.hasTor, preferOnion: dialPolicy.preferOnion })
  const headerRelay = new HeaderRelay(peerManager)
  // Seed selective fetch synchronously from explicit config so there is no
  // fetch-everything window between construction and mode resolution below.
  const txRelay = new TxRelay(peerManager, { bridgeName: config.name, selectiveFetch: config.fetchGlobalTxs === false, maxMempoolBytes: config.mempoolMaxBytes })
  const dataRelay = new DataRelay(peerManager)
  new MeshConfirmResponder(peerManager, store) // serves stored verified proofs to authenticated peers

  // ── 2b. Phase 2: Security layer ────────────────────────────
  const { PeerScorer } = await import('./lib/peer-scorer.js')
  const { ScoreActions } = await import('./lib/score-actions.js')
  const { DataValidator } = await import('./lib/data-validator.js')
  const { PeerHealth } = await import('./lib/peer-health.js')
  const { AnchorManager } = await import('./lib/anchor-manager.js')
  const { createHandshake } = await import('./lib/handshake.js')

  const scorer = new PeerScorer()
  const scoreActions = new ScoreActions(scorer, peerManager)
  const dataValidator = new DataValidator(peerManager, scorer)
  const peerHealth = new PeerHealth()
  const anchorManager = new AnchorManager(peerManager, {
    anchors: config.anchorBridges || []
  })

  const handshake = createHandshake({
    wif: config.wif,
    pubkeyHex: config.pubkeyHex,
    endpoint: leafMode.advertisedEndpoint,
    endpoints: leafMode.advertisedEndpoints
  })

  // Wire peer health tracking
  peerManager.on('peer:connect', ({ pubkeyHex, endpoint, endpoints }) => {
    peerHealth.recordSeen(pubkeyHex)
    scorer.setStakeAge(pubkeyHex, 7)
    if (endpoint) {
      const updated = gossipManager.updatePeerEndpoint({ pubkeyHex, endpoint, endpoints, meshId: config.meshId })
      if (updated) {
        console.log(`  Endpoint updated: ${pubkeyHex.slice(0, 16)}... → ${endpoint}`)
      }
    }
  })

  peerManager.on('peer:disconnect', ({ pubkeyHex }) => {
    peerHealth.recordOffline(pubkeyHex)
  })

  // Wire peer:message → health.recordSeen (any message = peer is alive)
  peerManager.on('peer:message', ({ pubkeyHex }) => {
    peerHealth.recordSeen(pubkeyHex)
  })

  // Ping infrastructure — 60s interval, measures latency for scoring
  const PING_INTERVAL_MS = 60000
  const pendingPings = new Map() // pubkeyHex → timestamp

  peerManager.on('peer:message', ({ pubkeyHex, message }) => {
    if (message.type === 'ping') {
      // Respond with pong
      const conn = peerManager.peers.get(pubkeyHex)
      if (conn) conn.send({ type: 'pong', nonce: message.nonce })
    } else if (message.type === 'pong') {
      // Record latency
      const sentAt = pendingPings.get(pubkeyHex)
      if (sentAt) {
        const latency = Date.now() - sentAt
        pendingPings.delete(pubkeyHex)
        if (!peerHealth.isInGracePeriod(pubkeyHex)) {
          scorer.recordPing(pubkeyHex, latency)
        }
      }
    }
  })

  const pingTimer = setInterval(() => {
    const nonce = Date.now().toString(36)
    for (const [pubkeyHex, conn] of peerManager.peers) {
      if (conn.connected) {
        // Check for timed-out previous pings
        if (pendingPings.has(pubkeyHex)) {
          if (!peerHealth.isInGracePeriod(pubkeyHex)) {
            scorer.recordPingTimeout(pubkeyHex)
          }
          pendingPings.delete(pubkeyHex)
        }
        pendingPings.set(pubkeyHex, Date.now())
        conn.send({ type: 'ping', nonce })
      }
    }
  }, PING_INTERVAL_MS)
  if (pingTimer.unref) pingTimer.unref()

  // Health check — every 10 minutes, detect inactive peers
  const HEALTH_CHECK_INTERVAL_MS = 10 * 60 * 1000
  const healthTimer = setInterval(() => {
    const { grace, inactive } = peerHealth.checkAll()
    for (const pk of inactive) {
      console.log(`Peer inactive (7d+): ${pk.slice(0, 16)}...`)
    }
  }, HEALTH_CHECK_INTERVAL_MS)
  if (healthTimer.unref) healthTimer.unref()

  // Start anchor monitoring
  anchorManager.startMonitoring()

  console.log(`  Security: scoring, validation, health, anchors active`)

  // ── 3. Address watcher — watch our own address + beacon ──
  const { AddressWatcher } = await import('./lib/address-watcher.js')
  const { addressToHash160 } = await import('./lib/output-parser.js')
  const { BEACON_ADDRESS } = await import('@relay-federation/common/protocol')
  const watcher = new AddressWatcher(txRelay, store)
  watcher.watchPubkey(config.pubkeyHex, 'self')
  const beaconHash160 = addressToHash160(BEACON_ADDRESS)
  // Label MUST be the base58 address: the watcher stores utxo.address = label, and the
  // self-sourced beacon scan looks it up via store.getUnspentByAddress(BEACON_ADDRESS).
  // A cosmetic label like 'beacon' would make utxo.address='beacon' and silently defeat self-sourcing.
  watcher.watchHash160(beaconHash160, BEACON_ADDRESS)
  console.log(`  Watching own address + beacon (${BEACON_ADDRESS})`)

  // ── 4. Gossip manager — P2P peer discovery ────────────────
  const { GossipManager } = await import('./lib/gossip.js')
  const privKey = PrivateKey.fromWif(config.wif)
  const gossipManager = new GossipManager(peerManager, {
    privKey,
    pubkeyHex: config.pubkeyHex,
    endpoint: leafMode.advertisedEndpoint,
    endpoints: leafMode.advertisedEndpoints,
    announce: leafMode.announce,
    meshId: config.meshId,
    directoryFailThreshold: config.directoryFailThreshold, // default 6 consecutive failed probes (see lib/gossip.js)
    directoryUnreachableMaxAgeMs: config.directoryUnreachableMaxAgeMs, // default 6 h
    endpointFilter: isPublicEndpoint // keep junk/non-public endpoints out of the directory + re-broadcast
  })

  // Add seed peers to gossip directory
  const seedPeers = config.seedPeers || []
  for (const seed of seedPeers) {
    gossipManager.addSeed(seed)
  }

  // ── 4a. Registry — track registered pubkeys for handshake gating ──
  const registeredPubkeys = new Set()
  registeredPubkeys.add(config.pubkeyHex) // always trust self
  const reminderState = new Map() // per-pubkey throttle for registration reminders
  // our own on-chain beacon registration status (populated by backfill, read by /status)
  const beaconStatus = { registered: false, registrationTxid: null, endpoint: null, checkedAt: null, endpoints: [], stakeTxid: null }
  const seedEndpoints = new Set()
  for (const seed of seedPeers) {
    if (seed.pubkeyHex) registeredPubkeys.add(seed.pubkeyHex)
    const ep = typeof seed === 'string' ? seed : seed.endpoint
    if (ep) seedEndpoints.add(ep)
  }
  console.log(`  Registry: ${registeredPubkeys.size} trusted pubkeys (self + seeds)`)

  // ── 4a-2. Registry — warm start from cache, then refresh in background ──
  // load the persisted registry (trusted pubkeys + known endpoints) FIRST so
  // the listener and peer dials never block on a chain scan. The on-chain beacon
  // backfill then runs in the BACKGROUND (it no longer gates startup) and refreshes
  // the cache + dials any newly-registered peers when it completes.
  const registryPath = join(dataDir, 'registry.json')
  const cachedRegistry = loadRegistry(registryPath)
  for (const pk of cachedRegistry.pubkeys) registeredPubkeys.add(pk)
  if (cachedRegistry.pubkeys.length) {
    console.log(`  Registry: warm start — ${cachedRegistry.pubkeys.length} cached pubkeys, ${cachedRegistry.peers.length} known endpoints`)
  }
  let discoveredPeers = cachedRegistry.peers
  // Self-sourced via our own store (the beacon address is watched); cold start falls back to
  // GorillaPool/WoC. bsvNode isn't up yet here, so pass only the store. NOT awaited.
  const beaconBackfillPromise = backfillBeaconRegistry(registeredPubkeys, config.pubkeyHex, { store }, beaconStatus)
    .then((fresh) => {
      if (fresh && fresh.length) discoveredPeers = fresh
      saveRegistry(registryPath, registeredPubkeys, fresh && fresh.length ? fresh : cachedRegistry.peers)
      // Dial peers the backfill just learned about that we're not already connected to.
      for (const p of (fresh || [])) {
        if (p.pubkeyHex !== config.pubkeyHex && !peerManager.peers.has(p.pubkeyHex)) {
          dial({ pubkeyHex: p.pubkeyHex, endpoint: p.endpoint, endpoints: p.endpoints })
        }
      }
      return fresh
    })
    .catch((e) => { console.log(`  Beacon backfill (bg) failed: ${e.message}`); return [] })

  // ── 4b. Beacon address watcher — detect on-chain registrations ──
  const { extractOpReturnData, decodePayload, PROTOCOL_PREFIX } = await import('@relay-federation/registry/lib/cbor.js')
  const { Transaction: BsvTx } = await import('@bsv/sdk')

  // Registry bootstrapped via discoverNewPeers() after server start (no WoC dependency)

  watcher.on('utxo:received', async ({ txid, hash160 }) => {
    if (hash160 !== beaconHash160) return

    try {
      const rawHex = await store.getTx(txid)
      if (!rawHex) return

      const tx = BsvTx.fromHex(rawHex)
      const opReturnOutput = tx.outputs.find(out =>
        out.satoshis === 0 && out.lockingScript.toHex().startsWith('006a')
      )
      if (!opReturnOutput) return

      const { prefix, cborBytes } = extractOpReturnData(opReturnOutput.lockingScript)
      if (prefix !== PROTOCOL_PREFIX) return

      const entry = decodePayload(cborBytes)
      // A record seen live may be unconfirmed or injected by a mesh peer, so it gets the full check:
      // the output it spends must be P2PKH to the key it names and the script must validate.
      // When the parent cannot be fetched it does not count here; the next backfill reads it again.
      const verdict = await acceptRecordVerified(tx, entry, (id) => fetchRawTx(id, { store, strict: true, rateLimit: true }))
      if (verdict.reason === 'unavailable') {
        console.log(`Beacon: record in ${txid.slice(0, 16)}... could not be verified (explorer unavailable); the key's state is unknown, the next scan retries`)
        return
      }
      if (!verdict.ok) {
        console.log(`Beacon: record in ${txid.slice(0, 16)}... ignored (${verdict.reason})`)
        return
      }

      if (entry.action === 'register') {
        const pubHex = Buffer.from(entry.pubkey).toString('hex')
        if (pubHex === config.pubkeyHex) return // skip self

        registeredPubkeys.add(pubHex)
        gossipManager.addSeed({
          pubkeyHex: pubHex,
          endpoint: entry.endpoint,
          meshId: entry.mesh_id
        })
        console.log(`Beacon: new registration detected — ${pubHex.slice(0, 16)}... @ ${entry.endpoint}`)
        const stakeAgeDays = Math.max(0, (Date.now() / 1000 - entry.timestamp) / 86400)
        scorer.setStakeAge(pubHex, stakeAgeDays)
      } else if (entry.action === 'deregister') {
        const pubHex = Buffer.from(entry.pubkey).toString('hex')
        registeredPubkeys.delete(pubHex)
        console.log(`Beacon: deregistration detected — ${pubHex.slice(0, 16)}...`)
      }
    } catch {
      // Skip unparseable beacon txs
    }
  })


  // ── Outbound handshake helper ──────────────────────────────
  function performOutboundHandshake (conn) {
    // guard against concurrent/duplicate handshakes on the same connection.
    // Re-discovery bursts (e.g. a peer gossiped 4× in one second) used to attach
    // multiple 'open' handlers; on (re)connect they fired overlapping handshakes
    // whose nonces crossed → repeated `invalid_signature` → the peer was torn down.
    // One handshake at a time per connection; the flag clears on close (below).
    if (conn._handshaking) return
    conn._handshaking = true
    const { message: helloMsg, nonce } = handshake.createHello()
    conn.send(helloMsg)

    const onMessage = (msg) => {
      if (msg.type === 'error') {
        // a peer rejected our handshake. Surface the reason — especially the
        // actionable beacon-registration reminder — instead of timing out silently.
        conn.removeListener('message', onMessage)
        clearTimeout(timeout)
        if (msg.error === 'not_registered') {
          console.log(`⚠ Peer ${conn.pubkeyHex?.slice(0, 16) || 'unknown'}... rejected us: not_registered`)
          if (msg.reason) console.log(`  ${msg.reason}`)
          console.log(`  → ${msg.hint || 'Run `relay-bridge register` to broadcast your on-chain beacon registration.'}`)
        } else {
          console.log(`Peer ${conn.pubkeyHex?.slice(0, 16) || 'unknown'}... rejected handshake: ${msg.error}`)
        }
        conn.destroy()
        return
      }
      if (msg.type === 'challenge_response') {
        conn.removeListener('message', onMessage)
        clearTimeout(timeout)
        const result = handshake.handleChallengeResponse(msg, nonce, conn.isSeed ? null : registeredPubkeys)
        if (result.error) {
          // when WE reject a peer for being unregistered, send it an actionable
          // beacon-registration reminder before dropping (it has no other channel to us).
          if (result.error === 'not_registered') {
            try { conn.send(buildNotRegisteredError()) } catch {}
            if (shouldRemind(reminderState, result.peerPubkey || conn.pubkeyHex)) {
              console.log(`[registry] peer ${(result.peerPubkey || conn.pubkeyHex).slice(0, 16)}... (${conn.endpoint}) is not registered on-chain — reminded it to run beacon registration`)
            }
          } else {
            console.log(`Handshake failed with ${conn.pubkeyHex.slice(0, 16)}...: ${result.error}`)
          }
          conn.destroy()
          return
        }
        // Re-key if we didn't know their real pubkey
        if (result.peerPubkey !== conn.pubkeyHex) {
          if (!conn.isSeed) {
            console.log(`  Unexpected pubkey from ${conn.endpoint}: dropping`)
            conn.destroy()
            return
          }
          peerManager.peers.delete(conn.pubkeyHex)
          conn.pubkeyHex = result.peerPubkey
        }

        // Tie-break duplicate connections (inbound may have been accepted during handshake)
        const existing = peerManager.peers.get(result.peerPubkey)
        if (existing && existing !== conn) {
          // If existing connection is dead, prefer new working connection
          if (!existing.connected) {
            console.log(`  Replacing dead connection to ${result.peerPubkey.slice(0, 16)}...`)
            existing._shouldReconnect = false
            existing.destroy()
          } else if (config.pubkeyHex > result.peerPubkey) {
            // Higher pubkey drops outbound — keep existing inbound
            console.log(`  Duplicate: keeping inbound from ${result.peerPubkey.slice(0, 16)}...`)
            conn._shouldReconnect = false
            conn.destroy()
            return
          } else {
            // Lower pubkey keeps outbound — drop existing inbound
            console.log(`  Duplicate: keeping outbound to ${result.peerPubkey.slice(0, 16)}...`)
            existing._shouldReconnect = false
            existing.destroy()
          }
        }

        peerManager.peers.set(result.peerPubkey, conn)
        // Learn seed pubkeys so future inbound connections from them pass registry check
        if (conn.isSeed && !registeredPubkeys.has(result.peerPubkey)) {
          registeredPubkeys.add(result.peerPubkey)
          console.log(`  Seed pubkey learned: ${result.peerPubkey.slice(0, 16)}...`)
        }
        conn.protocolVersion = result.selectedVersion // for version-gated features (PEX, v1.1+)
        console.log(`  Peer identified: ${result.peerPubkey.slice(0, 16)}... (v${result.selectedVersion})`)

        // Send verify to complete handshake
        conn.send(result.message)
        conn._handshaking = false // handshake complete
        conn.authenticated = true // crypto handshake complete with a registered (or seed) key: counts as a header voice
        conn.accepted = true // crypto peer: may relay mesh messages (the message gate checks `accepted`)
        // Handshake complete — now safe to announce peer:connect
        peerManager.emit('peer:connect', { pubkeyHex: conn.pubkeyHex, endpoint: conn.endpoint })
      }
    }
    conn.on('message', onMessage)

    // Timeout: if no challenge_response within 10s, drop
    const timeout = setTimeout(() => {
      conn.removeListener('message', onMessage)
      if (!conn.connected) return
      console.log(`Handshake timeout: ${conn.pubkeyHex?.slice(0, 16) || 'unknown'}...`)
      conn.destroy()
    }, 10000)
    if (timeout.unref) timeout.unref()

    // Clean up on close — prevent stale handler on reconnect
    conn.once('close', () => {
      clearTimeout(timeout)
      conn.removeListener('message', onMessage)
      conn._handshaking = false // allow a fresh handshake on the next reconnect
    })
  }

  // single dial entrypoint — connects (deduped by pubkey in connectToPeer) and
  // wires the open→handshake handler EXACTLY ONCE per connection. Re-discovery used to
  // attach a new 'open' handler each time, so a reconnect fired N concurrent handshakes.
  function dial (peer, opts = {}) {
    // Gate: no placeholder, no onion without Tor (logged once), no endpoint in failure backoff.
    if (peer.endpoint && !dialPolicy.canDial(peer.endpoint).ok) return null
    const conn = peerManager.connectToPeer(peer)
    if (!conn) return null
    if (opts.isSeed) conn.isSeed = true
    if (!conn._handshakeWired) {
      conn._handshakeWired = true
      conn.on('open', () => performOutboundHandshake(conn))
    }
    return conn
  }

  // ── 5. Start server ───────────────────────────────────────
  // g-192: host defaults to 0.0.0.0 but config.host can override (e.g. '::' for
  // dual-stack). startGossipListener===false (personal mode) skips the inbound
  // WebSocket server entirely (peer-manager honors it as authoritative).
  await peerManager.startServer({ port: config.port, host: leafMode.listenHost, pubkeyHex: config.pubkeyHex, endpoint: leafMode.advertisedEndpoint, handshake, refuseLegacyHello: leafMode.refuseLegacyHello, registeredPubkeys, seedEndpoints, startGossipListener: leafMode.startGossipListener, trustedInboundSources: config.trustedInboundSources, preAuthPerTrustedSource: config.preAuthPerTrustedSource, identityHandler: (nonce, ctx = {}) => createIdentityAnswer({ wif: config.wif, pubkeyHex: config.pubkeyHex, endpoint: leafMode.statusEndpoint, endpoints: leafMode.advertisedEndpoints, nonce, host: ctx.host || null }) })
  if (leafMode.startGossipListener === false) {
    console.log('  Personal mode: gossip listener disabled (outbound-only)')
  }
  console.log(`Bridge listening on port ${config.port}`)
  console.log(`  Pubkey: ${config.pubkeyHex}`)
  console.log(`  Mesh:   ${config.meshId}`)

  // ── 6. Persistence layer — save headers/txs to LevelDB ───
  headerRelay.on('header:new', async (header) => {
    try { await store.putHeader(header) } catch {}
  })

  headerRelay.on('header:sync', async ({ headers }) => {
    if (headers && headers.length) {
      try { await store.putHeaders(headers) } catch {}
    }
  })

  // ── 6b. BSV P2P header sync — connect to BSV nodes ──────
  const { BSVNodeClient } = await import('./lib/bsv-node-client.js')

  // Validated header chain (see lib/chain-tracker.js). Fed only from the BSV P2P client
  // or, with BSV P2P off, from lib/header-source.js (never from unchecked mesh gossip headers). The HTTP routes are separate and on unless
  // config.chainTracker.enabled is false.
  const { LocalChainTracker, MAINNET_CHECKPOINT } = await import('./lib/chain-tracker.js')
  const chainTrackerCfg = config.chainTracker || {}
  const chainTracker = new LocalChainTracker({
    store,
    maxTargetFactor: chainTrackerCfg.maxTargetFactor,
    maxTargetBits: chainTrackerCfg.maxTargetBits,
    checkpoint: chainTrackerCfg.checkpointBits
      ? { ...MAINNET_CHECKPOINT, bits: chainTrackerCfg.checkpointBits }
      : undefined
  })
  chainTracker.load()
    .then(() => chainTracker.replayFromStore())
    .catch((err) => console.error('[chain-tracker] start-up replay failed:', err?.message || err))

  // BSV P2P client: built only when p2p.enabled is not false (and not allTor). With it off there is no
  // BSV socket at all (no inbound, no outbound, no DNS seeds, no crawler, no good-peers dials) and bsvNode is null;
  // every user of it is null-safe. Headers then come from lib/header-source.js.
  let bsvNode = null
  let headerSource = null
  let txConfirmer = null
  if (modes.p2pEnabled) {
    // Auto-detect public IP for inbound P2P + addr advertisement
    let p2pPublicIp = null
    if (leafMode.lookupPublicIp) {
      try {
        const ipRes = await fetch('https://api.ipify.org?format=json', { signal: AbortSignal.timeout(5000) })
        if (ipRes.ok) p2pPublicIp = (await ipRes.json()).ip
      } catch {}
    }

    // Operating mode: by default the bridge is a SELF-SUFFICIENT chain observer —
    // it getdata's every globally-inv'd tx so it sees the mempool first-hand
    // without running a node (the core promise: runs standalone). Operators who
    // run their own node/indexer and serve reads from it can set
    // fetchGlobalTxs: false in config.json to skip the global mempool fetch:
    // invs are still tracked, own broadcasts still serve getdata and mesh-relay,
    // headers still sync — but no global tx bodies are downloaded. On a small
    // 1-core VPS this is the difference between a pegged CPU at mempool-burst
    // rates and a near-idle box. Default: true (self-sufficient).
    const fetchGlobalTxs = (typeof config.fetchGlobalTxs === 'boolean')
      ? config.fetchGlobalTxs
      : true
    console.log(`BSV P2P mode: ${fetchGlobalTxs ? 'self-sufficient (global mempool fetch)' : 'invs-only (fetchGlobalTxs: false)'}`)
    // Invs-only bridges also fetch mesh tx bodies selectively: only announces
    // tagged origin:'broadcast' (real federation writes) are downloaded, so a
    // self-sufficient mesh member's global-mempool chatter isn't re-imported.
    txRelay.setSelectiveFetch(!fetchGlobalTxs)

    bsvNode = new BSVNodeClient({
      enableInbound: leafMode.p2pInbound,
      listenPort: leafMode.p2pListenPort,
      publicIp: p2pPublicIp,
      persistPath: join(dataDir, 'good-peers.json'),
      // Peer crawler. config.p2p.crawlerUrl replaces it (null or "" turns it off). Under tor.dial "all" it goes through Tor.
      crawlerUrl: config.p2p && config.p2p.crawlerUrl !== undefined ? (config.p2p.crawlerUrl || null) : (config.crawlerUrl || null),
      fetch: (u, i) => dialPolicy.providerFetch(u, i),
      fetchGlobalTxs,
      seeds: config.dnsSeeds
    })

    // ── 6b-mesh. Bootstrap P2P from federation mesh ──────────
    // Query mesh peers for their tip height + connected BSV peer IPs
    // so we connect to P2P with an accurate height and known-good peers.
    {
      const meshPeerIps = new Set()
      let meshTip = null
      const meshConns = [...peerManager.peers.values()].filter(c => c.connected)
      if (meshConns.length > 0) {
        console.log(`[P2P] Bootstrapping from ${meshConns.length} mesh peers...`)
        const fetches = meshConns.map(async (conn) => {
          try {
            // ws://host:8333 -> http://host:9333/status (through Tor when the dial policy says so)
            const res = await dialPolicy.httpGet(conn.endpoint, '/status')
            if (!res || !res.ok) return
            const status = await res.json()
            // Grab their tip
            if (status.headers && status.headers.bestHeight > 0) {
              if (!meshTip || status.headers.bestHeight > meshTip.height) {
                meshTip = { height: status.headers.bestHeight, hash: status.headers.bestHash }
              }
            }
            // Grab their connected BSV peer IPs
            if (status.bsvNode && status.bsvNode.peers > 0 && status.bsvNode.peerList) {
              for (const p of status.bsvNode.peerList) {
                if (p.handshake && p.host) meshPeerIps.add(p.host)
              }
            }
          } catch {}
        })
        await Promise.allSettled(fetches)
      }
      // Also use headerRelay if it already has a tip from mesh header sync
      if (headerRelay.bestHeight > 0 && (!meshTip || headerRelay.bestHeight > meshTip.height)) {
        meshTip = { height: headerRelay.bestHeight, hash: headerRelay.bestHash }
      }
      if (meshTip || meshPeerIps.size > 0) {
        bsvNode.meshBootstrap(meshTip, [...meshPeerIps])
      }
    }

    bsvNode.on('headers', async ({ headers, count }) => {
      chainTracker.ingest(headers).catch((err) => console.error('[chain-tracker] ingest failed:', err?.message || err))
      // Feed into HeaderRelay for peer propagation
      const added = headerRelay.addHeaders(headers)
      if (added > 0) {
        console.log(`BSV P2P: synced ${added} headers (height: ${headerRelay.bestHeight})`)
        // Persist to LevelDB
        try { await store.putHeaders(headers) } catch {}
        // Announce to federation peers
        headerRelay.announceToAll()
      }
    })

    bsvNode.on('connected', ({ host }) => {
      console.log(`BSV P2P: connected to ${host}:8333`)
    })

    bsvNode.on('handshake', ({ userAgent, startHeight }) => {
      console.log(`BSV P2P: handshake complete (${userAgent}, height: ${startHeight})`)
    })

    bsvNode.on('disconnected', () => {
      console.log('BSV P2P: disconnected, will reconnect...')
    })

    bsvNode.on('error', (err) => {
      // Don't crash — just log. Show all errors so we can diagnose peer loss.
      console.log(`BSV P2P: ${err.code || 'ERROR'} — ${err.message}`)
    })

    // Track txids announced via BSV P2P inv (tx fetching handled by bsv-node-client relay)
    bsvNode.on('tx:inv', ({ txids }) => {
      for (const txid of txids) {
        txRelay.trackTxid(txid)
      }
    })

    // Feed raw txs from BSV P2P into the mesh relay + address watcher.
    // Tagged 'p2p-relay': this is global-mempool chatter, not a federation
    // write — mesh peers running invs-only mode skip downloading it.
    // An onion-only bridge does not announce them to mesh peers unless p2p.relayToMesh is true (see lib/p2p-mesh-feed.js).
    feedP2PTxs(bsvNode, txRelay, { relayToMesh: leafMode.p2pRelayToMesh })
    if (!leafMode.p2pRelayToMesh) console.log('[ONION] Transactions seen on BSV P2P are not announced to mesh peers (p2p.relayToMesh is off)')

    // Start the BSV P2P connection
    bsvNode.connect()
  } else {
    txRelay.setSelectiveFetch(true) // no global mempool without BSV P2P: only mesh broadcasts are fetched
    const { HeaderSource } = await import('./lib/header-source.js')
    const hcfg = config.headers || {}
    const torOnlyProviders = dialPolicy.hasTor && dialPolicy.mode === 'all'
    const JUNGLEBUS_BASE = 'https://junglebus.gorillapool.io'
    const headerKind = hcfg.providerKind || (torOnlyProviders ? 'junglebus' : 'woc')
    const providerBase = hcfg.provider === false ? null : (hcfg.providerBase || (torOnlyProviders && headerKind === 'junglebus' ? JUNGLEBUS_BASE : resolveUpstream(config).wocBaseUrl))
    const providerBases = providerBase ? (Array.isArray(hcfg.providerBases) && hcfg.providerBases.length ? hcfg.providerBases : [providerBase]) : []
    headerSource = new HeaderSource({
      peerManager,
      headerRelay,
      chainTracker,
      store,
      providerFetch: dialPolicy.hasTor && dialPolicy.mode === 'all' ? (u, i) => dialPolicy.torOnlyFetch(u, i) : (u, i) => dialPolicy.providerFetch(u, i),
      providerBase: providerBases[0] || null,
      providerBases,
      providerKind: headerKind,
      minAgree: hcfg.minAgree || 3,
      minAgreeWithProvider: hcfg.minAgreeWithProvider || 1,
      log: (m) => console.log(m)
    })
    headerRelay.setGate({ onAnnounce: (pk, m) => headerSource.onMeshAnnounce(pk, m), onHeaders: (pk, m) => headerSource.onMeshHeaders(pk, m) })
    await headerSource.start()
    {
      const { TxConfirmer } = await import('./lib/tx-confirmer.js')
      const ccfg = config.confirm || {}
      const confirmKind = ccfg.providerKind || (torOnlyProviders ? 'junglebus' : 'woc')
      const confirmBase = ccfg.providerBase || (torOnlyProviders && confirmKind === 'junglebus' ? JUNGLEBUS_BASE : (hcfg.providerBase || resolveUpstream(config).wocBaseUrl))
      txConfirmer = new TxConfirmer({ store, providerFetch: headerSource.providerFetch, providerBase: providerBase ? confirmBase : null, providerKind: confirmKind, chainTracker, peerManager, log: (m) => console.log(m) })
      txConfirmer.start()
    }
    // TODO: wire HeaderSource reorg to store.handleReorg (not done here)
    const label = modes.allTor ? '[ALL-TOR]' : '[P2P-OFF]'
    console.log(`${label} no direct connections: BSV P2P off, Teranode ${modes.teranodeEnabled ? 'ON' : 'off'}; headers from ${headerSource.sourceName}${providerBase ? '' : ' (no provider configured)'} (each header checked for proof of work, link and difficulty; accepted on the provider plus ${headerSource.minAgreeWithProvider} authenticated mesh voice(s), or ${headerSource.minAgree} authenticated mesh voices)`)
    if (!modes.allTor) console.log('[P2P-OFF] BSV P2P is off but allTor is not set: other routes still follow tor.dial')
  }

  // ── 6c. Teranode gossip — Pipe #4: direct miner mesh via libp2p ──
  const { TeranodeClient } = await import('./lib/teranode-client.js')
  const csvEnv = (k) => (process.env[k] ? process.env[k].split(',').map(s => s.trim()).filter(Boolean) : [])
  const teranodeClient = new TeranodeClient({
    enabled: modes.teranodeEnabled, // on by default; off with teranode.enabled false or allTor
    network: config.teranode?.network || 'mainnet',
    minPeers: config.teranode?.minPeers ?? 2,                                   // multi-miner floor
    staticPeers: config.teranode?.staticPeers || csvEnv('TERANODE_STATIC_PEERS'), // seed refresh (multiaddrs)
    dhtBootstrap: config.teranode?.dhtBootstrap || csvEnv('TERANODE_DHT_BOOTSTRAP'), // DHT bootstrap entry points
    // /dnsaddr names resolved at runtime (string, array, or false to turn off); default: the BSVA mainnet name
    dnsaddr: resolveDnsaddrSetting(config, dialPolicy, csvEnv('TERANODE_DNSADDR')),
    dhtProtocol: config.teranode?.dhtProtocol || process.env.TERANODE_DHT_PROTOCOL || undefined, // default: library protocol id
    targetPeers: config.teranode?.targetPeers, // default 4, max 8
    peerstorePath: join(dataDir, 'teranode-peers.json')
  })

  teranodeClient.on('bestblock', ({ data }) => {
    if (data && !data.raw) {
      console.log(`Teranode: best block update — ${JSON.stringify(data).slice(0, 120)}`)
    }
  })

  teranodeClient.on('block', ({ data }) => {
    if (data && !data.raw) {
      console.log(`Teranode: new block — ${JSON.stringify(data).slice(0, 120)}`)
    }
  })

  teranodeClient.on('subtree', ({ data }) => {
    // Subtree = tx batch from miners. Future: feed into txRelay
    // For now, just count them (logged in teranode-client.js status)
  })

  teranodeClient.on('rejected_tx', ({ data }) => {
    if (data && !data.raw) {
      console.log(`Teranode: rejected tx — ${JSON.stringify(data).slice(0, 120)}`)
    }
  })

  await teranodeClient.connect()

  // ── 7. Connect to peers ───────────────────────────────────
  let gossipStarted = false

  // Start gossip after first peer connection completes.
  // Delay 5s so all seed handshakes finish before gossip broadcasts
  // (immediate broadcast would send announce/getpeers through connections
  // whose inbound side is still waiting for verify — breaking the handshake).
  peerManager.on('peer:connect', () => {
    if (!gossipStarted) {
      gossipStarted = true
      setTimeout(() => {
        gossipManager.start()
        gossipManager.requestPeersFromAll()
        console.log('Gossip started')
        // convergence burst — re-request peer lists a few times in the first
        // minute so a freshly-started node fills its directory fast, instead of
        // waiting up to 10 min for the first periodic refresh.
        for (const ms of [15000, 45000]) {
          const t = setTimeout(() => gossipManager.requestPeersFromAll(), ms)
          if (t.unref) t.unref()
        }
      }, 5000)

      // Periodic peer refresh — re-request peer lists every 10 minutes
      // Catches registrations missed during downtime or initial gossip
      const PEER_REFRESH_MS = 10 * 60 * 1000
      const refreshTimer = setInterval(() => {
        gossipManager.requestPeersFromAll()
        // keep the warm-start cache current with pubkeys learned at runtime
        // (seeds, beacon watcher, gossip) so the next restart trusts them instantly.
        saveRegistry(registryPath, registeredPubkeys, discoveredPeers)
      }, PEER_REFRESH_MS)
      if (refreshTimer.unref) refreshTimer.unref()
    }
  })

  // Auto-connect to newly discovered peers (with reachability probe + IP diversity)
  const { probeEndpoint } = await import('./lib/endpoint-probe.js')
  const { checkPeerDiversity } = await import('./lib/ip-diversity.js') // isPublicEndpoint is statically imported

  // global outbound dial/probe budget — bounds amplification regardless of how many
  // endpoints get gossiped at us (20 burst, +1/s refill).
  const discoveryDialBudget = new TokenBucket({ capacity: 20, refillPerSec: 1 })

  gossipManager.on('peer:discovered', async ({ pubkeyHex, endpoint, endpoints }) => {
    if (peerManager.peers.has(pubkeyHex) || pubkeyHex === config.pubkeyHex) return

    // trust-gate BEFORE any outbound probe/dial. Only spend network resources on a
    // pubkey we already trust (on-chain registered or a configured seed). This neuters
    // gossip-driven amplification: a peer cannot make us probe/dial an arbitrary victim by
    // gossiping its endpoint — the pubkey must be registered on-chain (or seeded) first.
    if (!registeredPubkeys.has(pubkeyHex)) return

    // Per endpoint (the primary, then any further ones from a verified source), in dial order:
    //  - non-public endpoints (loopback / private / non-ws) are rejected, so PEX or gossip cannot
    //    induce dials to internal services (SSRF). Central choke for all discovery sources.
    //  - IP diversity, so peers do not cluster in one datacenter (and onion peers stay a minority)
    //  - the dial gate (no onion without Tor, no placeholder, failure backoff)
    // - a dial/probe budget token, then the reachability probe
    const picked = await dialPolicy.selectReachable(endpoint, endpoints, {
      isPublic: isPublicEndpoint,
      diversity: (ep) => checkPeerDiversity([...peerManager.peers.values()].filter(c => c.endpoint).map(c => c.endpoint), ep, { onionPeerShare: config.onionPeerShare }),
      takeBudget: () => discoveryDialBudget.take(),
      probeFn: probeEndpoint,
      onSkip: (ep, why) => {
        if (why === 'non-public') console.log(`Rejected non-public endpoint from ${pubkeyHex.slice(0, 16)}...: ${ep}`)
        else console.log(`IP diversity blocked: ${pubkeyHex.slice(0, 16)}... — ${why.replace(/^diversity: /, '')}`)
      }
    })
    if (picked.deferred) {
      console.log(`Dial budget exhausted — deferring ${pubkeyHex.slice(0, 16)}...`)
      return
    }
    for (const f of picked.failed || []) {
      // First failure is logged; later ones are skipped by canDial until the doubling retry time.
      if (f.firstFailure) console.log(`Probe failed: ${pubkeyHex.slice(0, 16)}... ${f.endpoint} — skipping (retry in ${Math.round(f.retryInMs / 60000)} min, longer after each failure)`)
    }
    if (!picked.endpoint) return

    console.log(`Discovered peer via gossip: ${pubkeyHex.slice(0, 16)}... ${picked.endpoint}`)
    dial({ pubkeyHex, endpoint: picked.endpoint, endpoints: picked.endpoints })
  })

  if (peerArg) {
    // Manual peer connection
    console.log(`Connecting to peer: ${peerArg}`)
    dial({ pubkeyHex: 'manual_peer', endpoint: peerArg })
  } else if (seedPeers.length > 0) {
    // Connect to seed peers (accept both string URLs and {pubkeyHex, endpoint} objects)
    // Validate: object-style seed peers MUST have pubkeyHex to avoid undefined key in peers map
    for (let i = 0; i < seedPeers.length; i++) {
      const seed = seedPeers[i]
      if (typeof seed === 'object' && !seed.pubkeyHex) {
        console.error(`ERROR: seedPeers[${i}] missing pubkeyHex. Get it from the peer's /status endpoint or config.json.`)
        process.exit(1)
      }
    }
    console.log(`Connecting to ${seedPeers.length} seed peer(s)...`)
    for (let i = 0; i < seedPeers.length; i++) {
      if (i > 0) await new Promise(r => setTimeout(r, 2000)) // stagger to avoid handshake races
      const seed = seedPeers[i]
      const endpoint = typeof seed === 'string' ? seed : seed.endpoint
      const pubkey = typeof seed === 'string' ? `seed_${i}` : seed.pubkeyHex
      dial({ pubkeyHex: pubkey, endpoint }, { isSeed: true })
    }
  } else if (config.apiKey) {
    // Fallback: scan chain for peers (legacy mode)
    console.log('No seed peers configured. Scanning chain for peers...')
    try {
      const { scanRegistry } = await import('@relay-federation/registry/lib/scanner.js')
      const { buildPeerList, excludeSelf } = await import('@relay-federation/registry/lib/discovery.js')
      const { savePeerCache, loadPeerCache } = await import('@relay-federation/registry/lib/peer-cache.js')

      const cachePath = join(dir, 'cache', 'peers.json')
      let peers = await loadPeerCache(cachePath)

      if (!peers) {
        if (!config.spvEndpoint) {
          // Fail closed: with no operator-supplied SPV/registry endpoint we do NOT phone a
          // default host to discover federation peers. Peer discovery falls back to the DNS
          // seeds + fallback nodes; set config.spvEndpoint to your own endpoint to enable
          // registry-based federation discovery.
          console.warn('[registry] no spvEndpoint configured — skipping registry peer discovery')
          peers = []
        } else {
          const entries = await scanRegistry({
            spvEndpoint: config.spvEndpoint,
            apiKey: config.apiKey
          })
          peers = buildPeerList(entries)
          peers = excludeSelf(peers, config.pubkeyHex)
          await savePeerCache(peers, cachePath)
        }
      }

      console.log(`Found ${peers.length} peers`)
      for (const peer of peers) {
        dial(peer)
      }
    } catch (err) {
      console.log(`Peer scan failed: ${err.message}`)
      console.log('Start with manual peer: relay-bridge start ws://peer:port')
    }
  } else if (discoveredPeers.length > 0) {
    // Zero-config: connect to peers discovered from on-chain beacon registry
    console.log(`Connecting to ${discoveredPeers.length} peer(s) discovered from on-chain registry...`)
    for (let i = 0; i < discoveredPeers.length; i++) {
      if (i > 0) await new Promise(r => setTimeout(r, 2000)) // stagger to avoid handshake races
      const { pubkeyHex, endpoint, endpoints } = discoveredPeers[i]
      dial({ pubkeyHex, endpoint, endpoints })
    }
  } else {
    console.log('No peers found. Register your bridge first: relay-bridge register')
    console.log('  Or connect manually: relay-bridge start ws://peer:port')
  }

  // ── 8. Status server ──────────────────────────────────────
  const statusPort = config.statusPort || 9333
  const statusServer = new StatusServer({
    port: statusPort,
    peerManager,
    headerRelay,
    txRelay,
    dataRelay,
    config,
    configDir: defaultConfigDir(),
    scorer,
    peerHealth,
    bsvNodeClient: bsvNode,
    p2pEnabled: modes.p2pEnabled,
    allTor: modes.allTor,
    headerSource: headerSource || { status: () => p2pHeaderStatus(bsvNode) },
    teranodeClient,
    store,
    addressWatcher: watcher,
    performOutboundHandshake,
    registeredPubkeys,
    gossipManager,
    beaconStatus,
    chainTracker,
    advertisedEndpoint: leafMode.statusEndpoint,
    advertisedEndpoints: leafMode.advertisedEndpoints,
    dialPolicy,
    originProtect: leafMode.onionOnly,
    securityWarnings: leafMode.securityWarnings,
    bindAddress: leafMode.statusBindAddress
  })
  await statusServer.start()

  // Restricted listener for tunnels (the onion, a VPS front): only /status (anonymous view), /discover
  // and /health, never the dashboard or any operator route. Off unless onion.exposeStatus or
  // meshStatus.enabled is true; loopback by default.
  let meshStatusListener = null
  if (config.onion?.exposeStatus === true || config.meshStatus?.enabled === true) {
    const { MeshStatusListener } = await import('./lib/mesh-status-listener.js')
    meshStatusListener = new MeshStatusListener({
      getStatus: () => statusServer.getStatus({ authenticated: false, anonymous: true }),
      getDiscover: ({ host, proto }) => statusServer.buildDiscover({ host, proto, authenticated: false, anonymous: true }),
      getHealth: () => statusServer.buildHealth(),
      port: config.meshStatus?.port ?? 9334,
      bind: config.meshStatus?.bind || '127.0.0.1'
    })
    // Wallet-facing routes: the status server's own handlers in anonymous mode (the status secret is
    // ignored, the x402 gate applies). meshStatus.broadcast: false leaves out POST /api/broadcast.
    for (const [method, path] of RESTRICTED_WALLET_ROUTES) {
      // Onion-only: broadcast through the onion is off unless meshStatus.broadcast is true, because a
      // submitted transaction is the one thing that can tie the onion to this machine.
      if (path === '/api/broadcast' && !leafMode.restrictedBroadcast) continue
      meshStatusListener.mount(method, path, (req, res) => statusServer.handleRestricted(req, res))
    }
    await meshStatusListener.start()
    const a = meshStatusListener.address()
    console.log(`  Mesh status (restricted: /status /discover /health): http://${a.address}:${a.port}`)
  }
  statusServer.startAppMonitoring()
  console.log(`  Status: http://127.0.0.1:${statusPort}/status`)

  // ── Peer discovery — bootstrap registry from seed peers, then periodic refresh ──
  const knownEndpoints = new Set()
  for (const sp of (config.seedPeers || [])) knownEndpoints.add(sp.endpoint)
  knownEndpoints.add(leafMode.advertisedEndpoint)

  async function discoverNewPeers () {
    const peersToQuery = (config.seedPeers || []).map(sp => ({ ...(typeof sp === 'string' ? { endpoint: sp } : sp), trusted: true })) // operator-configured: may be on a private network
    for (const [, conn] of peerManager.peers) {
      if (conn.endpoint && conn.readyState === 1) peersToQuery.push({ endpoint: conn.endpoint })
    }
    for (const peer of peersToQuery) {
      try {
        const ep = peer.endpoint || ''
        const isOnionHost = classifyEndpoint(ep).kind === 'onion'
        if (isOnionHost && (!dialPolicy.hasTor || httpBackoff.shouldSkip(ep))) continue
        let res
        try {
          res = await dialPolicy.httpGet(ep, '/discover', { trusted: peer.trusted === true })
        } catch (e) {
          if (isOnionHost) httpBackoff.recordFailure(ep)
          continue
        }
        if (!res || !res.ok) { if (isOnionHost && res) httpBackoff.recordFailure(ep); continue }
        if (isOnionHost) httpBackoff.recordSuccess(ep)
        const data = await res.json()
        if (!data.bridges) continue
        for (const b of data.bridges) {
          if (!b.endpoint) continue
          if (b.pubkeyHex) registeredPubkeys.add(b.pubkeyHex)
          seedEndpoints.add(b.endpoint)
          if (knownEndpoints.has(b.endpoint)) continue
          knownEndpoints.add(b.endpoint)
          const conn = dial({ endpoint: b.endpoint, pubkeyHex: b.pubkeyHex })
          if (conn) {
            const msg = `Discovered new peer: ${b.name || b.pubkeyHex?.slice(0, 16) || b.endpoint}`
            console.log(msg)
            statusServer.addLog(msg)
          }
        }
      } catch {}
    }
  }
  await discoverNewPeers()
  console.log(`  Registry: ${registeredPubkeys.size} trusted pubkeys after peer discovery`)
  setTimeout(discoverNewPeers, 5000)
  setInterval(discoverNewPeers, 300000)

  // ── Low-peer re-discovery trigger ──
  // If active peers fall below the floor, re-discover immediately instead of waiting for the
  // 5-min cycle: first PEX from any remaining peers/seeds (discoverNewPeers), then — if still
  // short — re-scan the on-chain beacon registry (self-sourced via store/bsv-node, WoC backup)
  // and dial discoveries through the existing probe + IP-diversity path.
  const MIN_PEERS = config.minPeers ?? 3
  let _rediscovering = false
  const activePeerCount = () => {
    let n = 0
    for (const [, conn] of peerManager.peers) if (conn.connected || conn.readyState === 1) n++
    return n
  }
  async function ensurePeerFloor (reason) {
    if (_rediscovering) return
    if (activePeerCount() >= MIN_PEERS) return
    _rediscovering = true
    try {
      const note = `Low-peer trigger: ${activePeerCount()}/${MIN_PEERS} active (${reason}) — re-discovering`
      console.log(note); statusServer.addLog(note)
      await discoverNewPeers()
      if (activePeerCount() < MIN_PEERS) {
        // No peers left to PEX from — re-scan the beacon registry (self-sourced) and dial.
        const peers = await backfillBeaconRegistry(registeredPubkeys, config.pubkeyHex, { store, bsvNode })
        for (const p of peers) {
          if (!p.endpoint) continue
          if (p.pubkeyHex && (peerManager.peers.has(p.pubkeyHex) || p.pubkeyHex === config.pubkeyHex)) continue
          gossipManager.emit('peer:discovered', p) // reuses probe + IP-diversity + connect
        }
      }
    } catch (e) {
      console.log(`  Low-peer trigger error: ${e.message}`)
    } finally {
      _rediscovering = false
    }
  }
  peerManager.on('peer:disconnect', () => { ensurePeerFloor('peer disconnect') })
  setInterval(() => ensurePeerFloor('watchdog'), 60000)

  // ── PEX (peer exchange) — protocol v1.1+ ──
  // v1.1 peers share their known-peer lists so the mesh propagates new nodes without every
  // node re-scanning the chain. Strictly gated on the negotiated version: canonical v1.0 peers
  // are never sent get_peers and never receive a v1.1-only message (handshake negotiates down
  // to 1.0 with them), so this is fully backward-compatible with the unpatched fleet.
  const { peerSupportsPex, buildPeerList, selectDialTargets, PEX_MAX, GET_PEERS_MIN_INTERVAL_MS } = await import('./lib/pex.js')
  const { isPublicEndpoint: pexIsPublic } = await import('./lib/ip-diversity.js')
  const _lastGetPeers = new Map() // pubkeyHex → ts (rate-limit inbound get_peers)
  const _lastPeersMsg = new Map() // pubkeyHex → ts (rate-limit inbound 'peers')
  const PEERS_MIN_INTERVAL_MS = 1000
  const knownPeerList = () => buildPeerList(peerManager.peers, {
    getLastSeen: (pk) => peerHealth.getLastSeen(pk),
    getScore: (pk) => (scorer ? scorer.getScore(pk) : null),
    max: PEX_MAX
  })
  const requestPeersFrom = (conn) => {
    if (peerSupportsPex(conn)) { try { conn.send({ type: 'get_peers' }) } catch {} }
  }
  peerManager.on('peer:message', ({ pubkeyHex, message }) => {
    if (!message || typeof message !== 'object') return
    if (message.type === 'get_peers') {
      const now = Date.now()
      if (now - (_lastGetPeers.get(pubkeyHex) || 0) < GET_PEERS_MIN_INTERVAL_MS) return // rate-limit
      _lastGetPeers.set(pubkeyHex, now)
      const conn = peerManager.peers.get(pubkeyHex)
      if (conn) { try { conn.send({ type: 'peers', peers: knownPeerList() }) } catch {} }
    } else if (message.type === 'peers' && Array.isArray(message.peers)) {
      // rate-limit inbound 'peers' per sender + cap the list length before processing.
      if (!allowPerKey(_lastPeersMsg, pubkeyHex, PEERS_MIN_INTERVAL_MS)) return
      const incoming = message.peers.slice(0, PEX_MAX * 2)
      // Dial best reconnect pointers first; drop self/known/non-public (SSRF) endpoints.
      const targets = selectDialTargets(incoming, {
        selfPubkey: config.pubkeyHex,
        hasPeer: (pk) => peerManager.peers.has(pk),
        isPublic: pexIsPublic,
        max: PEX_MAX
      })
      for (const t of targets) gossipManager.emit('peer:discovered', t) // reuses probe + IP/ASN diversity + dial
    }
  })
  // Ask new v1.1 peers for their list; refresh from all v1.1 peers every 2 min.
  peerManager.on('peer:connect', ({ pubkeyHex }) => {
    const conn = peerManager.peers.get(pubkeyHex)
    if (peerSupportsPex(conn)) setTimeout(() => requestPeersFrom(conn), 2000)
  })
  setInterval(() => { for (const [, conn] of peerManager.peers) requestPeersFrom(conn) }, 120000)

  // ── 9. Log events (dual: console + status server ring buffer) ──
  peerManager.on('peer:connect', ({ pubkeyHex }) => {
    const msg = `Peer connected: ${pubkeyHex.slice(0, 16)}...`
    console.log(msg)
    statusServer.addLog(msg)
  })

  peerManager.on('peer:disconnect', ({ pubkeyHex }) => {
    const msg = `Peer disconnected: ${pubkeyHex ? pubkeyHex.slice(0, 16) + '...' : 'unknown'}`
    console.log(msg)
    statusServer.addLog(msg)
  })

  headerRelay.on('header:sync', ({ pubkeyHex, added, bestHeight }) => {
    const msg = `Synced ${added} headers from ${pubkeyHex.slice(0, 16)}... (height: ${bestHeight})`
    console.log(msg)
    statusServer.addLog(msg)
  })

  // Per-tx logging is SAMPLED 1/100 (same pattern as the [P2P relay] log in
  // bsv-node-client.js). At mempool-firehose rates (200+ tx/s) two unsampled
  // console.logs per tx are ~400 blocking journald/pipe writes/sec on the SAME
  // event loop that serves HTTP — enough to starve /health on a 1-core VPS —
  // plus ~6.5 GB/day of log churn. The relay behavior itself is unchanged.
  let _newTxLogN = 0
  let _meshRelayLogN = 0
  txRelay.on('tx:new', ({ txid, rawHex }) => {
    _newTxLogN = (_newTxLogN + 1) % Number.MAX_SAFE_INTEGER
    if (_newTxLogN % 100 === 0) {
      const msg = `New tx: ${txid} [sampled 1/100, total=${_newTxLogN}]`
      console.log(msg)
      statusServer.addLog(msg)
    }

    // Fix 3: Relay mesh-received txs to BSV P2P peers.
    // If the BSV network already has this tx (we saw its inv/body from a BSV
    // peer), re-broadcasting is redundant — skip. Inv-only entries count on
    // purpose: an inv from a BSV peer proves the network holds the tx.
    // Not in an onion-only bridge: a mesh tx relayed to BSV peers from here would show the home IP as a relay
    // point for it (config p2p.relayMeshTx true turns it back on).
    if (rawHex && (!leafMode.onionOnly || config.p2p?.relayMeshTx === true) && bsvNode && !bsvNode.hasSeenOnNetwork(txid)) {
      const relayed = bsvNode.broadcastTx(rawHex)
      if (relayed) {
        _meshRelayLogN = (_meshRelayLogN + 1) % Number.MAX_SAFE_INTEGER
        if (_meshRelayLogN % 100 === 0) {
          console.log(`[mesh→P2P] ${txid.slice(0, 12)}... relayed to BSV peers [sampled 1/100, total=${_meshRelayLogN}]`)
        }
      }
    }
  })

  dataRelay.on('data:new', ({ topic, pubkeyHex }) => {
    const msg = `Data envelope: ${topic} from ${pubkeyHex.slice(0, 16)}...`
    console.log(msg)
    statusServer.addLog(msg)
  })

  watcher.on('utxo:received', ({ txid, vout, satoshis }) => {
    const msg = `UTXO received: ${txid}:${vout} (${satoshis} sat)`
    console.log(msg)
    statusServer.addLog(msg)
  })

  watcher.on('utxo:spent', ({ txid, vout, spentByTxid }) => {
    const msg = `UTXO spent: ${txid.slice(0, 16)}...:${vout} by ${spentByTxid.slice(0, 16)}...`
    console.log(msg)
    statusServer.addLog(msg)
  })

  // Phase 2 events
  scoreActions.on('peer:disconnected', ({ pubkeyHex, score }) => {
    console.log(`Score disconnect: ${pubkeyHex.slice(0, 16)}... (score: ${score.toFixed(2)})`)
  })

  scoreActions.on('peer:blacklisted', ({ pubkeyHex, score }) => {
    console.log(`Blacklisted: ${pubkeyHex.slice(0, 16)}... (score: ${score.toFixed(2)}, 24h)`)
  })

  dataValidator.on('validation:fail', ({ pubkeyHex, type, reason }) => {
    console.log(`Bad data from ${pubkeyHex.slice(0, 16)}...: ${type} — ${reason}`)
  })

  anchorManager.on('anchor:disconnect', ({ pubkeyHex }) => {
    console.log(`Anchor disconnected: ${pubkeyHex.slice(0, 16)}...`)
  })

  anchorManager.on('anchor:low_score', ({ pubkeyHex, score }) => {
    console.log(`Anchor low score: ${pubkeyHex.slice(0, 16)}... (${score.toFixed(2)})`)
  })

  peerHealth.on('peer:recovered', ({ pubkeyHex }) => {
    console.log(`Peer recovered: ${pubkeyHex.slice(0, 16)}...`)
  })

  // ── 10. Graceful shutdown ─────────────────────────────────
  const shutdown = async () => {
    console.log('\nShutting down...')
    clearInterval(pingTimer)
    clearInterval(healthTimer)
    anchorManager.stopMonitoring()
    if (bsvNode) { bsvNode.disconnect(); console.log('BSV P2P client stopped') }
    if (headerSource) headerSource.stop()
    if (txConfirmer) txConfirmer.stop()
    await teranodeClient.disconnect()
    gossipManager.stop()
    await statusServer.stop()
    if (meshStatusListener) await meshStatusListener.stop()
    await peerManager.shutdown()
    clearInterval(txPruneTimer)
    await store.close()
    console.log('Database closed.')
    process.exit(0)
  }

  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)

  // Don't swallow-and-continue by default. The old handlers logged and kept the process alive,
  // so a fatal left the bridge wedged in an undefined state — and because it never exited, a
  // supervisor (systemd Restart=always, pm2, docker restart-policy) never restarted it, so only
  // a MANUAL restart recovered it. Log → best-effort flush the store → exit(1) so the supervisor
  // heals cleanly. Re-entrancy-guarded so a fault during the flush can't loop.
  // BREAKING vs 5.2.x: set BRIDGE_SURVIVE_UNHANDLED=1 to keep the old log-and-continue behavior
  // (e.g. a bare run with no supervisor).
  const _surviveUnhandled = process.env.BRIDGE_SURVIVE_UNHANDLED === '1'
  let _fatalExiting = false
  const _fatalExit = (label, err) => {
    if (_surviveUnhandled) { console.log(`${label} (surviving): ${err && err.message ? err.message : err}`); return }
    if (_fatalExiting) return
    _fatalExiting = true
    console.log(`${label}: ${err && err.message ? err.message : err}`)
    if (err && err.stack) console.log(err.stack)
    Promise.resolve(store.close()).catch(() => {}).finally(() => process.exit(1))
    // Hard backstop: if the flush hangs, still exit.
    setTimeout(() => process.exit(1), 3000).unref()
  }
  process.on('uncaughtException', (err) => { _fatalExit('Uncaught exception', err) })
  process.on('unhandledRejection', (err) => { _fatalExit('Unhandled rejection', err) })
}

async function cmdStatus () {
  const dir = defaultConfigDir()

  if (!(await configExists(dir))) {
    console.log('No config found. Run: relay-bridge init')
    process.exit(1)
  }

  const config = await loadConfig(dir)
  const statusPort = config.statusPort || 9333

  let status
  try {
    const res = await fetch(`http://127.0.0.1:${statusPort}/status`)
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    status = await res.json()
  } catch {
    console.log('Bridge is not running.')
    console.log(`  (expected status server on port ${statusPort})`)
    console.log('  Start it with: relay-bridge start')
    process.exit(1)
  }

  console.log('Bridge Status\n')

  // Bridge identity
  console.log('  Bridge')
  console.log(`    Pubkey:   ${status.bridge.pubkeyHex}`)
  console.log(`    Endpoint: ${status.bridge.endpoint}`)
  console.log(`    Mesh:     ${status.bridge.meshId}`)
  console.log(`    Uptime:   ${formatUptime(status.bridge.uptimeSeconds)}`)

  // Peers
  console.log('')
  console.log(`  Peers (${status.peers.connected}/${status.peers.max})`)
  if (status.peers.list.length === 0) {
    console.log('    (no peers)')
  } else {
    for (const peer of status.peers.list) {
      const tag = peer.connected ? 'connected' : 'disconnected'
      console.log(`    ${peer.pubkeyHex.slice(0, 16)}... ${peer.endpoint} (${tag})`)
    }
  }

  // Headers
  console.log('')
  console.log('  Headers')
  console.log(`    Best Height: ${status.headers.bestHeight}`)
  console.log(`    Best Hash:   ${status.headers.bestHash || '(none)'}`)
  console.log(`    Stored:      ${status.headers.count}`)

  // Transactions
  console.log('')
  console.log('  Transactions')
  console.log(`    Mempool: ${status.txs.mempool}`)
  console.log(`    Seen:    ${status.txs.seen}`)

  // BSV Node
  if (status.bsvNode) {
    console.log('')
    console.log('  BSV Node')
    console.log(`    Status: ${status.bsvNode.enabled === false ? 'Off (all-Tor / p2p.enabled false)' : status.bsvNode.connected ? 'Connected' : 'Disconnected'}`)
    if (status.headerSource) console.log(`    Headers: ${status.headerSource.source}${status.headerSource.stale ? ' STALE' : ''}${status.headerSource.ageSeconds != null ? ' (age ' + status.headerSource.ageSeconds + 's)' : ''}`)
    console.log(`    Host:   ${status.bsvNode.host || '-'}`)
    console.log(`    Height: ${status.bsvNode.height || '-'}`)
  }

  // Wallet
  if (status.wallet) {
    console.log('')
    console.log('  Wallet')
    console.log(`    Balance: ${status.wallet.balanceSats !== null ? status.wallet.balanceSats + ' sats' : '-'}`)
  }
}

function readTokenStdin () {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) { resolve(''); return }
    let data = ''
    process.stdin.setEncoding('utf8')
    process.stdin.on('data', (c) => { data += c })
    process.stdin.on('end', () => resolve(data))
  })
}

async function cmdPublishReachability () {
  const dir = defaultConfigDir()
  if (!(await configExists(dir))) {
    console.log('No config found. Run: relay-bridge init')
    process.exit(1)
  }

  // Token from argv[3] (a token string OR a path to a file holding it), else read stdin — so a minted
  // token pipes straight in: `python tools/reachability_mint.py … --quiet | relay-bridge publish-reachability`
  let token = process.argv[3]
  if (token) {
    try {
      const { existsSync, readFileSync } = await import('node:fs')
      if (existsSync(token)) token = readFileSync(token, 'utf8').trim()
    } catch { /* treat argv[3] as the literal token */ }
  } else {
    token = (await readTokenStdin()).trim()
  }
  if (!token) {
    console.log('Usage: relay-bridge publish-reachability <token|file>   (or pipe the token on stdin)')
    console.log('Mint the token with the companion wallet:')
    console.log('  python tools/reachability_mint.py --service <svc> --seq <n> --endpoint onion,<addr> --quiet')
    process.exit(1)
  }

  const config = await loadConfig(dir)
  const { PersistentStore } = await import('./lib/persistent-store.js')
  const { runPublishReachability } = await import('./lib/actions.js')

  const dataDir = config.dataDir || join(dir, 'data')
  const store = new PersistentStore(dataDir)
  await store.open()

  try {
    const result = await runPublishReachability({
      config,
      store,
      token,
      dialPolicy: dialPolicyForCommand(config),
      log: (type, msg) => console.log(`  ${msg}`)
    })
    console.log(`\nPublished. txid: ${result.txid}`)
    console.log(`Discovery (TKRMREG1) script-hash: ${result.markerScriptHash}`)
  } finally {
    await store.close()
  }
}

async function cmdFund () {
  const rawHex = process.argv[3]

  const dir = defaultConfigDir()

  if (!(await configExists(dir))) {
    console.log('No config found. Run: relay-bridge init')
    process.exit(1)
  }

  const config = await loadConfig(dir)
  dialPolicyForCommand(config)
  const { PersistentStore } = await import('./lib/persistent-store.js')
  const { runFund } = await import('./lib/actions.js')

  const dataDir = config.dataDir || join(dir, 'data')
  const store = new PersistentStore(dataDir)
  await store.open()

  try {
    if (rawHex) {
      // Manual mode: raw hex provided as argument
      await runFund({
        config,
        store,
        rawHex,
        log: (type, msg) => console.log(`  ${msg}`)
      })
    } else {
      // Auto-detect: scan bridge address for incoming UTXOs
      const addr = config.address
      if (!addr) {
        console.log('No address in config. Re-run: relay-bridge init')
        process.exit(1)
      }

      console.log(`Checking ${addr} for funds...`)

      // Query GorillaPool for unspent outputs
      let utxos = []
      try {
        const resp = await fetch(
          `https://ordinals.gorillapool.io/api/txos/address/${addr}/unspent`,
          { signal: AbortSignal.timeout(15000) }
        )
        if (resp.ok) {
          const data = await resp.json()
          if (Array.isArray(data)) utxos = data
        }
      } catch {}

      if (utxos.length === 0) {
        console.log('No funds found yet.')
        console.log(`  Send BSV to: ${addr}`)
        console.log('  Then run this command again.')
        process.exit(0)
      }

      console.log(`Found ${utxos.length} output(s). Importing...`)

      // Deduplicate by txid
      const txids = [...new Set(utxos.map(u => u.txid).filter(Boolean))]
      let imported = 0

      for (const txid of txids) {
        const hex = await fetchRawTx(txid)
        if (!hex) {
          console.log(`  Skipped ${txid.slice(0, 12)}... (could not fetch)`)
          continue
        }
        try {
          await runFund({
            config,
            store,
            rawHex: hex,
            log: (type, msg) => console.log(`  ${msg}`)
          })
          imported++
        } catch (err) {
          console.log(`  Skipped ${txid.slice(0, 12)}...: ${err.message}`)
        }
      }

      console.log(`\nDone. Imported ${imported} transaction(s).`)
    }
  } catch (err) {
    console.log(`Fund failed: ${err.message}`)
    process.exit(1)
  } finally {
    await store.close()
  }
}

async function cmdDeregister () {
  const dir = defaultConfigDir()

  if (!(await configExists(dir))) {
    console.log('No config found. Run: relay-bridge init')
    process.exit(1)
  }

  const config = await loadConfig(dir)
  const reason = process.argv[3] || 'shutdown'

  const { PersistentStore } = await import('./lib/persistent-store.js')
  const { runDeregister } = await import('./lib/actions.js')

  const dataDir = config.dataDir || join(dir, 'data')
  const store = new PersistentStore(dataDir)
  await store.open()

  console.log('Deregistration details:\n')

  try {
    await runDeregister({
      config,
      store,
      reason,
      dialPolicy: dialPolicyForCommand(config),
      log: (type, msg) => console.log(type === 'done' ? msg : `  ${msg}`)
    })
    console.log('')
    console.log('Your bridge will be removed from peer lists on next scan cycle.')
  } catch (err) {
    console.log(`Deregistration failed: ${err.message}`)
    await store.close()
    process.exit(1)
  }

  await store.close()
}

function formatUptime (seconds) {
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  const secs = seconds % 60

  if (days > 0) return `${days}d ${hours}h ${minutes}m`
  if (hours > 0) return `${hours}h ${minutes}m ${secs}s`
  if (minutes > 0) return `${minutes}m ${secs}s`
  return `${secs}s`
}
