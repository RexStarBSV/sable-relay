import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import dns from 'node:dns'
import WebSocket, { WebSocketServer } from 'ws'
import { createTorTransport, parseSocksAddress, socksConnect } from '../lib/socks-agent.js'
import { startFakeSocks } from './helpers/fake-socks.js'

const ONION = 'lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion'

async function startWs () {
  const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' })
  await new Promise(r => wss.on('listening', r))
  wss.on('connection', (ws) => ws.on('message', (m) => ws.send('echo:' + m)))
  return wss
}

describe('parseSocksAddress', () => {
  it('parses host:port and objects, refuses junk', () => {
    assert.deepEqual(parseSocksAddress('127.0.0.1:9052'), { host: '127.0.0.1', port: 9052 })
    assert.deepEqual(parseSocksAddress({ host: 'h', port: 1 }), { host: 'h', port: 1 })
    assert.throws(() => parseSocksAddress('nope'))
    assert.throws(() => parseSocksAddress('h:99999'))
    assert.throws(() => parseSocksAddress(undefined))
  })
})

describe('socks agent (fake SOCKS5 server)', () => {
  it('a ws dial through the agent sends the onion name as a domain name and never resolves it locally', async () => {
    const wss = await startWs()
    const socks = await startFakeSocks({ [`${ONION}:8333`]: { port: wss.address().port } })
    const origLookup = dns.lookup
    const origPromLookup = dns.promises.lookup
    let lookups = 0
    dns.lookup = (...a) => { lookups++; return origLookup(...a) }
    dns.promises.lookup = (...a) => { lookups++; return origPromLookup(...a) }
    try {
      const tor = createTorTransport({ socks: socks.address })
      const ws = new WebSocket(`ws://${ONION}:8333`, { agent: tor.agentFor(`ws://${ONION}:8333`) })
      const reply = await new Promise((resolve, reject) => {
        ws.on('open', () => ws.send('hi'))
        ws.on('message', (m) => { resolve(m.toString()); ws.close() })
        ws.on('error', reject)
      })
      assert.equal(reply, 'echo:hi')
      assert.equal(socks.requests.length, 1)
      assert.equal(socks.requests[0].atyp, 3, 'domain name address type')
      assert.equal(socks.requests[0].name, ONION)
      assert.equal(socks.requests[0].port, 8333)
      assert.equal(lookups, 0, 'no local DNS lookup')
    } finally {
      dns.lookup = origLookup
      dns.promises.lookup = origPromLookup
      await socks.close(); wss.close()
    }
  })

  it('sends an IP literal as a domain name too', async () => {
    const wss = await startWs()
    const socks = await startFakeSocks({ [`203.0.113.7:8333`]: { port: wss.address().port } })
    const tor = createTorTransport({ socks: socks.address })
    const ws = new WebSocket('ws://203.0.113.7:8333', { agent: tor.agentFor('ws://203.0.113.7:8333') })
    await new Promise((resolve, reject) => { ws.on('open', resolve); ws.on('error', reject) })
    ws.close()
    assert.equal(socks.requests[0].atyp, 3)
    assert.equal(socks.requests[0].name, '203.0.113.7')
    await socks.close(); wss.close()
  })

  it('fails when the proxy refuses (no fallback to a direct connection)', async () => {
    const wss = await startWs()
    const socks = await startFakeSocks({ [`127.0.0.1:${wss.address().port}`]: { port: wss.address().port } }, { replyCode: 5 })
    const tor = createTorTransport({ socks: socks.address })
    const ep = `ws://127.0.0.1:${wss.address().port}`
    const ws = new WebSocket(ep, { agent: tor.agentFor(ep) })
    const err = await new Promise((resolve) => { ws.on('open', () => resolve(null)); ws.on('error', resolve) })
    assert.ok(err, 'dial must fail')
    assert.match(err.message, /connection refused/)
    await socks.close(); wss.close()
  })

  it('fails when the proxy is down', async () => {
    const socks = await startFakeSocks()
    const addr = socks.address
    await socks.close()
    await assert.rejects(socksConnect({ host: '127.0.0.1', port: Number(addr.split(':')[1]) }, 'x.example', 80))
  })

  it('times out when the proxy never answers the connect request', async () => {
    const socks = await startFakeSocks({}, { stall: true })
    await assert.rejects(socksConnect({ host: '127.0.0.1', port: socks.port }, 'x.example', 80, { timeoutMs: 150 }), /timeout/)
    await socks.close()
  })

  it('uses separate credentials per purpose when isolation is on, none when off', async () => {
    const wss = await startWs()
    const target = { [`h.example:1`]: { port: wss.address().port } }
    const socks = await startFakeSocks(target, { requireAuth: true })
    const tor = createTorTransport({ socks: socks.address })
    for (const purpose of ['mesh', 'probe']) {
      const ws = new WebSocket('ws://h.example:1', { agent: tor.agentFor('ws://h.example:1', purpose) })
      await new Promise((resolve, reject) => { ws.on('open', resolve); ws.on('error', reject) })
      ws.close()
    }
    assert.notEqual(socks.requests[0].creds.user, socks.requests[1].creds.user)
    assert.equal(socks.requests[0].creds.pass, socks.requests[1].creds.pass)
    await socks.close()
    const plain = await startFakeSocks(target)
    const tor2 = createTorTransport({ socks: plain.address, isolate: false })
    const ws = new WebSocket('ws://h.example:1', { agent: tor2.agentFor('ws://h.example:1') })
    await new Promise((resolve, reject) => { ws.on('open', resolve); ws.on('error', reject) })
    ws.close()
    assert.equal(plain.requests[0].creds, null)
    await plain.close(); wss.close()
  })

  it('torHttpGet reads a JSON status through the proxy', async () => {
    const srv = http.createServer((req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ path: req.url, ok: 1 })) })
    await new Promise(r => srv.listen(0, '127.0.0.1', r))
    const socks = await startFakeSocks({ [`${ONION}:9333`]: { port: srv.address().port } })
    const tor = createTorTransport({ socks: socks.address })
    const r = await tor.torHttpGet(`http://${ONION}:9333/status`)
    assert.equal(r.ok, true)
    assert.deepEqual(r.json(), { path: '/status', ok: 1 })
    assert.equal(socks.requests[0].name, ONION)
    await assert.rejects(tor.torHttpGet('ftp://x'))
    await socks.close(); srv.close()
  })

  it('torHttpGet refuses an oversized response and times out', async () => {
    const srv = http.createServer((req, res) => { if (req.url === '/slow') return; res.end('x'.repeat(5000)) })
    await new Promise(r => srv.listen(0, '127.0.0.1', r))
    const socks = await startFakeSocks({ 'h.example:80': { port: srv.address().port } })
    const tor = createTorTransport({ socks: socks.address })
    await assert.rejects(tor.torHttpGet('http://h.example/big', { maxBytes: 100 }))
    await assert.rejects(tor.torHttpGet('http://h.example/slow', { timeoutMs: 200 }), /timeout/)
    await socks.close(); srv.closeAllConnections(); srv.close()
  })

  it('checkReachable reports whether the SOCKS port answers', async () => {
    const socks = await startFakeSocks()
    const tor = createTorTransport({ socks: socks.address })
    assert.equal(await tor.checkReachable(), true)
    await socks.close()
    assert.equal(await tor.checkReachable(300), false)
  })
})
