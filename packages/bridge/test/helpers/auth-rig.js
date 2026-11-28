import http from 'node:http'
import { StatusServer } from '../../lib/status-server.js'
import { bridgeWif, bridgeKey } from './pay-fixtures.js'

export const bridgeId = bridgeKey.toPublicKey().toString()

/** A real StatusServer on a loopback port. opts.config is merged over the defaults. */
export async function authRig (opts = {}) {
  const t = { p2p: [], relay: [] }
  const server = new StatusServer({
    config: { wif: bridgeWif, statusSecret: 's3cret', statusBindAddress: '127.0.0.1', ...(opts.config || {}) },
    store: opts.store || null,
    chainTracker: opts.tracker || null,
    txRelay: {
      mempool: new Map(), knownTxids: new Set(), seen: new Set(),
      broadcastTx: (id, hex) => { t.relay.push([id, hex]); return 1 },
      confirmTx () {},
      getConfirmations: () => ({ bridges: 0, totalBsvPeers: 0, confirmations: [] })
    },
    bsvNodeClient: {
      connectedCount: 3,
      on () {},
      hasSeenOnNetwork: () => false,
      broadcastTxAndWait: async (hex) => { t.p2p.push(hex) }
    }
  })
  server._port = 0
  await server.start()
  const port = server._server.address().port
  return { server, t, port, base: `http://127.0.0.1:${port}`, stop: () => server.stop() }
}

/**
 * A loopback proxy in front of the bridge. `mutate({ method, url, headers, body })` may return a
 * changed request; every request is recorded.
 */
export async function startProxy (targetPort, mutate = (r) => r) {
  const recorded = []
  const proxy = http.createServer((req, res) => {
    const chunks = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      let r = { method: req.method, url: req.url, headers: { ...req.headers }, body: Buffer.concat(chunks) }
      recorded.push({ ...r, headers: { ...r.headers } })
      r = mutate(r) || r
      const out = http.request({ host: '127.0.0.1', port: targetPort, method: r.method, path: r.url, headers: { ...r.headers, 'content-length': r.body.length } }, (pr) => {
        res.writeHead(pr.statusCode, pr.headers)
        pr.pipe(res)
      })
      out.on('error', () => { res.writeHead(502); res.end() })
      out.end(r.body)
    })
  })
  await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve))
  return { recorded, port: proxy.address().port, base: `http://127.0.0.1:${proxy.address().port}`, stop: () => new Promise(resolve => proxy.close(resolve)) }
}
