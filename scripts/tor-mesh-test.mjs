#!/usr/bin/env node
// Two-bridge mesh test over a throwaway onion service. OPERATOR-RUN: it uses the real Tor network.
//
//   node scripts/tor-mesh-test.mjs [--tor /usr/bin/tor] [--dir <parent dir for the temp files>] [--wait-seconds 300]
//
// What it does, and only this:
//   - starts its own Tor instance (own data directory, own SOCKS port) and stops it at the end;
//   - creates a throwaway onion service that points at bridge B's loopback listener;
//   - uses two throwaway bridge keys and a private mesh id; each side is the other's only peer;
//   - composes the library classes directly (PeerManager, handshake, gossip): no registry scan,
//     no BSV P2P, no status server, no contact with the real mesh, nothing on chain.
//
// Pass criteria: handshake over the onion, an announce received, 10 pings answered, and a reconnect
// after the Tor stream is cut. Exit code 0 on pass, 1 on failure.
//
// The checks live in runMeshChecks(), which takes a SOCKS address and an onion name, so they can also
// run offline against a fake SOCKS server (see test/tor-mesh-script.test.js).

import '../packages/bridge/crypto-polyfill.js'
import { spawn } from 'node:child_process'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, existsSync, chmodSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import net from 'node:net'
import { pathToFileURL } from 'node:url'
import { PrivateKey } from '@bsv/sdk'
import { PeerManager } from '../packages/bridge/lib/peer-manager.js'
import { createHandshake } from '../packages/bridge/lib/handshake.js'
import { GossipManager } from '../packages/bridge/lib/gossip.js'
import { createDialPolicy } from '../packages/bridge/lib/dial-policy.js'

const MESH_ID = 'tor-mesh-test'
const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms))

function waitFor (predicate, ms, what) {
  return new Promise((resolve, reject) => {
    const started = Date.now()
    const tick = () => {
      let v
      try { v = predicate() } catch { v = false }
      if (v) return resolve(v)
      if (Date.now() - started > ms) return reject(new Error(`timeout waiting for ${what}`))
      setTimeout(tick, 250)
    }
    tick()
  })
}

function makeIdentity (endpoint) {
  const key = PrivateKey.fromRandom()
  const pubkeyHex = key.toPublicKey().toString()
  return { key, pubkeyHex, wif: key.toWif(), endpoint, handshake: createHandshake({ wif: key.toWif(), pubkeyHex, endpoint }) }
}

/**
 * The checks. Bridge B listens on a loopback port that the onion (or a fake SOCKS server) maps to
 * `onionHost:8333`. Bridge A has no listener and dials B through the SOCKS port.
 *
 * @param {object} o
 * @param {string} o.socks "host:port" of the SOCKS5 proxy that can reach the onion
 * @param {string} o.onionHost the onion host name (no ws://, no port)
 * @param {number} o.listenPort the loopback port bridge B listens on
 * @param {PeerManager} o.serverPm bridge B's PeerManager, already listening on listenPort
 * @param {object} o.idA, o.idB identities from makeIdentity
 * @param {(m: string) => void} [o.log]
 * @param {number} [o.connectWaitMs=300000] how long to keep trying the first dial (a new onion takes time to publish)
 * @returns {Promise<{ pass: boolean, results: Array<{ name: string, ok: boolean, detail?: string }> }>}
 */
export async function runMeshChecks (o) {
  const log = o.log || (() => {})
  const results = []
  const record = (name, ok, detail) => { results.push({ name, ok, detail }); log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' (' + detail + ')' : ''}`) }
  const { idA, idB, serverPm } = o
  const onionEndpoint = `ws://${o.onionHost}:8333`

  // Bridge B: handshake responder is already wired by startServer. Gossip + ping responder on B.
  const gossipB = new GossipManager(serverPm, { privKey: idB.key, pubkeyHex: idB.pubkeyHex, endpoint: onionEndpoint, meshId: MESH_ID, announceIntervalMs: 2000 })
  const directoryB = new Map()
  gossipB.on('peer:discovered', (p) => directoryB.set(p.pubkeyHex, p))
  serverPm.on('peer:message', ({ pubkeyHex, message }) => {
    if (message.type === 'tor_test_ping') serverPm.peers.get(pubkeyHex)?.send({ type: 'tor_test_pong', n: message.n })
  })
  const connectsAtB = []
  serverPm.on('peer:connect', (e) => connectsAtB.push(e))

  // Bridge A: dials B's onion through the SOCKS port.
  const policy = createDialPolicy({ socks: o.socks, dial: 'onion', isolate: true })
  const pmA = new PeerManager()
  pmA.setDialOptions({ agentFor: policy.agentFor, hasTor: policy.hasTor, preferOnion: true })
  const gossipA = new GossipManager(pmA, { privKey: idA.key, pubkeyHex: idA.pubkeyHex, endpoint: 'ws://0.0.0.0:0', meshId: MESH_ID, announce: false })
  const pongs = new Set()
  pmA.on('peer:message', ({ message }) => { if (message.type === 'tor_test_pong') pongs.add(message.n) })

  // Outbound handshake (the same three messages the bridge's performOutboundHandshake sends).
  let handshakes = 0
  const wire = (conn) => {
    if (conn._wired) return
    conn._wired = true
    conn.on('open', () => {
      const { message, nonce } = idA.handshake.createHello()
      const onMessage = (m) => {
        if (m.type !== 'challenge_response') return
        conn.removeListener('message', onMessage)
        const r = idA.handshake.handleChallengeResponse(m, nonce, null)
        if (r.error) return
        conn.send(r.message)
        conn.authenticated = true // as cli.js performOutboundHandshake does once the handshake completes
        conn.accepted = true // crypto peer: the message gate checks `accepted`
        handshakes++
      }
      conn.on('message', onMessage)
      conn.send(message)
    })
  }

  let conn
  try {
    // 1. Handshake over the onion. The first dial can fail while the new onion service is published.
    conn = pmA.connectToPeer({ pubkeyHex: idB.pubkeyHex, endpoint: onionEndpoint })
    if (!conn) throw new Error('connectToPeer returned nothing (is Tor configured?)')
    conn._reconnectDelay = 5000
    conn.on('error', (e) => log(`  dial error: ${e.message}`))
    wire(conn)
    await waitFor(() => connectsAtB.length >= 1 && handshakes >= 1, o.connectWaitMs ?? 300000, 'the handshake over the onion')
    record('handshake over the onion', true, `B saw ${connectsAtB[0].pubkeyHex.slice(0, 12)}...`)

    // 2. An announce is received. A is a leaf (announces nothing), so B announces and A receives it.
    gossipB.start()
    await waitFor(() => gossipA.getDirectory().some(p => p.pubkeyHex === idB.pubkeyHex), 30000, 'an announce from B')
    record('announce received over the onion', true)
    gossipB.stop()

    // 3. Ten pings.
    for (let n = 1; n <= 10; n++) { conn.send({ type: 'tor_test_ping', n }); await sleep(200) }
    await waitFor(() => pongs.size === 10, 60000, '10 pongs')
    record('10 pings answered', true)

    // 4. Cut the Tor stream; A must reconnect and complete the handshake again.
    const before = connectsAtB.length
    conn.ws.terminate()
    await waitFor(() => connectsAtB.length > before, 180000, 'a reconnect after the cut')
    record('reconnect after the Tor stream is cut', true)
  } catch (e) {
    record('checks', false, e.message)
  } finally {
    try { conn && conn.destroy() } catch {}
    try { gossipB.stop() } catch {}
    try { await pmA.shutdown() } catch {}
  }
  return { pass: results.length > 0 && results.every(r => r.ok), results }
}

async function freePort () {
  return new Promise((resolve, reject) => {
    const s = net.createServer()
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)) })
    s.on('error', reject)
  })
}

async function main () {
  const args = process.argv.slice(2)
  const opt = (name, dflt) => { const i = args.indexOf(name); return i >= 0 && args[i + 1] ? args[i + 1] : dflt }
  const torBin = opt('--tor', 'tor')
  const parent = opt('--dir', process.env.TMPDIR || tmpdir())
  const waitMs = Number(opt('--wait-seconds', '300')) * 1000
  const root = mkdtempSync(join(parent, 'tor-mesh-test-'))
  const hsDir = join(root, 'hs')
  const dataDir = join(root, 'data')
  mkdirSync(hsDir, { mode: 0o700 }); mkdirSync(dataDir, { mode: 0o700 })
  chmodSync(hsDir, 0o700); chmodSync(dataDir, 0o700)

  const socksPort = await freePort()
  const idB = makeIdentity('ws://pending.invalid:8333')
  const idA = makeIdentity('ws://0.0.0.0:0')

  const serverPm = new PeerManager()
  let tor = null
  let code = 1
  try {
    // Bridge B's listener first, so the onion can point at it. B trusts A's key (private test).
    idB.handshake = createHandshake({ wif: idB.wif, pubkeyHex: idB.pubkeyHex, endpoint: 'ws://0.0.0.0:0' })
    const listenPort = await freePort()
    await serverPm.startServer({
      port: listenPort,
      host: '127.0.0.1',
      pubkeyHex: idB.pubkeyHex,
      endpoint: 'ws://0.0.0.0:0',
      handshake: idB.handshake,
      registeredPubkeys: new Set([idA.pubkeyHex, idB.pubkeyHex]),
      trustedInboundSources: ['127.0.0.1']
    })

    writeFileSync(join(root, 'torrc'), [
      `DataDirectory ${dataDir}`,
      `SocksPort 127.0.0.1:${socksPort}`,
      'ControlPort 0',
      `HiddenServiceDir ${hsDir}`,
      'HiddenServiceVersion 3',
      `HiddenServicePort 8333 127.0.0.1:${listenPort}`,
      'Log notice stdout'
    ].join('\n') + '\n')

    console.log(`Starting a throwaway Tor instance in ${root} (SOCKS 127.0.0.1:${socksPort})...`)
    tor = spawn(torBin, ['-f', join(root, 'torrc')], { stdio: ['ignore', 'pipe', 'pipe'] })
    let bootstrapped = false
    tor.stdout.on('data', (d) => {
      const t = d.toString()
      if (/Bootstrapped 100%/.test(t)) bootstrapped = true
      const m = /Bootstrapped (\d+)%/.exec(t)
      if (m && Number(m[1]) % 25 === 0) console.log(`  tor: bootstrapped ${m[1]}%`)
    })
    let torExit = null
    tor.on('exit', (c) => { torExit = c })
    await waitFor(() => bootstrapped || torExit !== null, 180000, 'Tor to bootstrap')
    if (torExit !== null) throw new Error(`Tor exited early with code ${torExit}`)
    await waitFor(() => existsSync(join(hsDir, 'hostname')), 30000, 'the onion hostname file')
    const onionHost = readFileSync(join(hsDir, 'hostname'), 'utf8').trim()
    console.log(`Throwaway onion service: ${onionHost}`)

    const { pass, results } = await runMeshChecks({
      socks: `127.0.0.1:${socksPort}`,
      onionHost,
      listenPort,
      serverPm,
      idA,
      idB,
      log: (m) => console.log(m),
      connectWaitMs: waitMs
    })
    console.log(pass ? '\nTor mesh test: PASS' : '\nTor mesh test: FAIL')
    console.log(JSON.stringify(results, null, 2))
    code = pass ? 0 : 1
  } catch (e) {
    console.log(`Tor mesh test: FAIL (${e.message})`)
  } finally {
    try { await serverPm.shutdown() } catch {}
    if (tor && !tor.killed) {
      tor.kill('SIGTERM') // only the process this script started
      await sleep(1500)
    }
    try { rmSync(root, { recursive: true, force: true }) } catch {}
    console.log('Stopped the throwaway Tor instance and removed its directory.')
  }
  process.exit(code)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main()
}

export { makeIdentity }
