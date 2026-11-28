import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import WebSocket from 'ws'
import { PeerManager } from '../lib/peer-manager.js'

// Idle sockets from loopback: they open and send no hello, so each holds a pre-auth slot.
async function openIdle (port, n) {
  const socks = []
  let closedEarly = 0
  for (let i = 0; i < n; i++) {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`)
    ws.on('error', () => {})
    ws.on('close', () => { closedEarly++ })
    socks.push(ws)
  }
  await new Promise(r => setTimeout(r, 400))
  const alive = socks.filter(w => w.readyState === WebSocket.OPEN).length
  return { socks, alive, closedEarly }
}

async function run (extra, n) {
  const pm = new PeerManager()
  await pm.startServer({ port: 0, host: '127.0.0.1', ...extra })
  const port = pm._server.address().port
  const r = await openIdle(port, n)
  for (const w of r.socks) w.terminate()
  await pm.shutdown()
  return r
}

describe('pre-auth cap per source', () => {
  it('default: 10 idle sockets from one address, the rest are closed', async () => {
    const r = await run({}, 25)
    assert.equal(r.alive, 10)
  })
  it('a trusted front gets 64', async () => {
    const r = await run({ trustedInboundSources: ['127.0.0.1'] }, 40)
    assert.equal(r.alive, 40)
  })
  it('the per-front cap is configurable and the default holds for other sources', async () => {
    const r = await run({ trustedInboundSources: ['127.0.0.1'], preAuthPerTrustedSource: 20 }, 30)
    assert.equal(r.alive, 20)
    const other = await run({ trustedInboundSources: ['10.9.9.9'] }, 25)
    assert.equal(other.alive, 10)
  })
})
