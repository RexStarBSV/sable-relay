import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { StatusServer } from '../../lib/status-server.js'
import { PersistentStore } from '../../lib/persistent-store.js'
import { bridgeWif, makeTracker } from './pay-fixtures.js'

export const PAYTO = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'

/**
 * A StatusServer wired for payments, a real store in a temp directory, stubs for the network paths.
 * opts: config (merged), tracker, p2p ('ok'|'fail'|fn(hex)=>bool ok), dir (reuse a store directory)
 */
export async function payRig (opts = {}) {
  const dir = opts.dir || await mkdtemp(join(tmpdir(), 'bridge-pay-'))
  const store = new PersistentStore(dir)
  await store.open()
  const t = { p2p: [], relay: [], confirm: [] }
  const p2pOk = opts.p2p === undefined ? () => true : (typeof opts.p2p === 'function' ? opts.p2p : (() => opts.p2p === 'ok'))
  const tracker = opts.tracker === undefined ? makeTracker({}) : opts.tracker
  const config = {
    wif: bridgeWif,
    statusSecret: 's3cret',
    x402: { enabled: true, payTo: PAYTO, endpoints: { 'POST:/v1/tx': 1000, 'POST:/broadcast': 1000, 'POST:/api/broadcast': 1000 } },
    ...(opts.config || {})
  }
  const server = new StatusServer({
    config,
    store,
    chainTracker: tracker,
    txRelay: {
      mempool: new Map(),
      knownTxids: new Set(),
      seen: new Set(),
      broadcastTx: (id, hex) => { t.relay.push([id, hex]); return 2 },
      confirmTx: (...a) => { t.confirm.push(a) },
      getConfirmations: () => ({ bridges: t.confirm.length, totalBsvPeers: 0, confirmations: [] })
    },
    bsvNodeClient: {
      connectedCount: opts.noPeers ? 0 : 4,
      on () {},
      hasSeenOnNetwork: () => false,
      broadcastTxAndWait: async (hex) => { t.p2p.push(hex); if (!p2pOk(hex)) throw new Error('nobody asked') }
    }
  })
  const close = async () => { await store.close().catch(() => {}); if (!opts.dir) await rm(dir, { recursive: true, force: true }) }
  return { server, store, t, dir, config, tracker, close }
}

export const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms))
