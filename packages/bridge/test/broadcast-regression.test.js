import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { StatusServer } from '../lib/status-server.js'
import { realTx } from './helpers/block-fixtures.js'
import { inproc } from './helpers/inproc.js'

// The answers of POST /broadcast and POST /api/broadcast, and their side effects, were recorded
// from the code before the waterfall moved into lib/broadcast-core.js (REGEN=1 rewrites the file).
const FIXTURE = fileURLToPath(new URL('./fixtures/broadcast-regression.json', import.meta.url))
const realFetch = globalThis.fetch
const origError = console.error
afterEach(() => { globalThis.fetch = realFetch; console.error = origError })

const tx = realTx(11)
const rawHex = tx.toHex()

function mockUpstream ({ arc, woc }) {
  const calls = []
  globalThis.fetch = async (url, opts = {}) => {
    const u = String(url)
    calls.push({ url: u, method: opts.method, contentType: opts.headers?.['Content-Type'] })
    const mk = (spec) => {
      if (spec === 'throw') throw new Error('offline')
      return { ok: spec.ok, status: spec.status || (spec.ok ? 200 : 400), json: async () => spec.body, text: async () => JSON.stringify(spec.body || '') }
    }
    if (u.includes('arc.gorillapool.io')) return mk(arc)
    if (u.includes('api.whatsonchain.com') && u.endsWith('/tx/raw')) return mk(woc)
    throw new Error('network is not available in tests: ' + u)
  }
  return calls
}

const SCENARIOS = {
  p2p: { p2p: 'ok', arc: 'throw', woc: 'throw' },
  arc: { p2p: 'fail', arc: { ok: true, body: { txStatus: 'SEEN_ON_NETWORK' } }, woc: 'throw' },
  arcStoredThenWoc: { p2p: 'fail', arc: { ok: true, body: { txStatus: 'STORED' } }, woc: { ok: true, body: {} } },
  allFail: { p2p: 'fail', arc: { ok: false, status: 460, body: {} }, woc: { ok: false, status: 400, body: {} } },
  noP2pNode: { p2p: 'none', arc: 'throw', woc: { ok: true, body: {} } }
}

async function run (route, sc) {
  console.error = () => {}
  const trace = { relay: [], confirm: [], putTx: [], spent: [], p2p: [] }
  const calls = mockUpstream(sc)
  const server = new StatusServer({
    config: { statusSecret: 's3cret' },
    txRelay: {
      mempool: new Map(),
      broadcastTx: (txid, hex) => { trace.relay.push([txid, hex.length]); return 2 },
      confirmTx: (...a) => { trace.confirm.push(a) },
      getConfirmations: () => ({ bridges: 1, totalBsvPeers: 4, confirmations: [{ ok: true }] })
    },
    bsvNodeClient: {
      connectedCount: sc.p2p === 'none' ? 0 : 4,
      on () {},
      broadcastTxAndWait: async (hex, ms) => { trace.p2p.push([hex.length, ms]); if (sc.p2p !== 'ok') throw new Error('no getdata') }
    },
    store: {
      putTx: async (id, hex) => { trace.putTx.push([id, hex.length]) },
      markInputSpent: async (...a) => { trace.spent.push(a) }
    }
  })
  const body = route === '/broadcast' ? { rawHex } : { rawTx: rawHex }
  const r = await inproc(server, { method: 'POST', url: route, headers: { Authorization: 'Bearer s3cret', 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  return { status: r.status, text: r.text, trace, upstream: calls }
}

describe('POST /broadcast and POST /api/broadcast answers and side effects are unchanged', () => {
  const recorded = existsSync(FIXTURE) ? JSON.parse(readFileSync(FIXTURE, 'utf8')) : {}
  const out = {}
  for (const route of ['/broadcast', '/api/broadcast']) {
    for (const [name, sc] of Object.entries(SCENARIOS)) {
      it(`${route} ${name}`, async () => {
        const got = await run(route, sc)
        out[`${route} ${name}`] = got
        if (process.env.REGEN === '1') { writeFileSync(FIXTURE, JSON.stringify(out, null, 1)); return }
        assert.deepEqual(got, recorded[`${route} ${name}`])
      })
    }
  }
})
