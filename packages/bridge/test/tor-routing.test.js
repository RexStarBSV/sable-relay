import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { createTorTransport, socksConnect } from '../lib/socks-agent.js'
import { createDialPolicy, isLocalHost } from '../lib/dial-policy.js'
import { parseDnsaddrTxt, resolveDnsaddrSetting, MAX_DNSADDR_RECORDS } from '../lib/teranode-dnsaddr.js'
import { BSVNodeClient } from '../lib/bsv-node-client.js'
import { startFakeSocks } from './helpers/fake-socks.js'

const ID = (c) => 'Qm' + c.repeat(44)

async function web (handler) {
  const srv = http.createServer(handler)
  await new Promise(r => srv.listen(0, '127.0.0.1', r))
  return srv
}

describe('tor.dial "all": provider fetches go through the SOCKS proxy', () => {
  it('a provider fetch reaches the target only through SOCKS; "onion" mode and local hosts stay direct', async () => {
    const srv = await web((req, res) => res.end(JSON.stringify({ via: req.url })))
    const socks = await startFakeSocks({ 'api.example:80': { port: srv.address().port } })
    const all = createDialPolicy({ socks: socks.address, dial: 'all' })
    const r = await all.providerFetch('http://api.example/v1/x')
    assert.deepEqual(await r.json(), { via: '/v1/x' })
    assert.equal(socks.requests.at(-1).name, 'api.example')
    // POST with a body and the Response shape the broadcast code needs
    const p = await all.providerFetch('http://api.example/post', { method: 'POST', body: Buffer.from('ab', 'hex') })
    assert.equal(p.ok, true)
    // a local URL never goes to Tor
    const before = socks.requests.length
    const local = await all.providerFetch(`http://127.0.0.1:${srv.address().port}/local`)
    assert.equal((await local.json()).via, '/local')
    assert.equal(socks.requests.length, before)
    // "onion" mode: a plain host is fetched directly (here the host does not resolve, so it must fail without SOCKS use)
    const onion = createDialPolicy({ socks: socks.address, dial: 'onion' })
    const n = socks.requests.length
    await assert.rejects(onion.providerFetch('http://api.invalid/x'))
    assert.equal(socks.requests.length, n, 'not routed through Tor in onion mode')
    await socks.close(); srv.closeAllConnections(); srv.close()
  })

  it('fails closed: with the proxy down a provider fetch under "all" does not fall back to a direct fetch', async () => {
    const srv = await web((req, res) => res.end('direct'))
    const socks = await startFakeSocks({})
    const all = createDialPolicy({ socks: socks.address, dial: 'all' })
    await socks.close()
    await assert.rejects(all.providerFetch(`http://example.test:${srv.address().port}/`))
    srv.close()
  })

  it('isLocalHost', () => {
    for (const h of ['localhost', '127.0.0.1', '10.1.2.3', '192.168.0.5', '172.20.0.1', '[::1]']) assert.equal(isLocalHost(h), true, h)
    for (const h of ['api.whatsonchain.com', '8.8.8.8', '172.32.0.1']) assert.equal(isLocalHost(h), false, h)
  })

  it('the bridge P2P crawler fetch uses the fetch it is given', async () => {
    const seen = []
    const c = new BSVNodeClient({ seeds: [], crawlerUrl: 'http://crawler.example/peers', fetch: async (u) => { seen.push(u); return { json: async () => ({ peers: [] }) } } })
    await c._discoverPeers()
    assert.ok(seen.includes('http://crawler.example/peers'))
  })
})

describe('dnsaddr', () => {
  it('drops non-public targets and takes at most 16 records', () => {
    const recs = [[`dnsaddr=/ip4/127.0.0.1/tcp/9905/p2p/${ID('A')}`], [`dnsaddr=/ip4/10.0.0.1/tcp/9905/p2p/${ID('B')}`], [`dnsaddr=/dns4/localhost/tcp/9905/p2p/${ID('C')}`]]
    for (let i = 1; i <= 40; i++) recs.push([`dnsaddr=/ip4/8.8.${i}.${i}/tcp/9905/p2p/${ID('D')}`])
    const out = parseDnsaddrTxt(recs)
    assert.equal(out.length, MAX_DNSADDR_RECORDS)
    assert.ok(out.every(o => o.host.startsWith('8.8.')))
  })

  it('is off under tor.dial "all" unless named explicitly', () => {
    const all = { mode: 'all', hasTor: true }
    assert.deepEqual(resolveDnsaddrSetting({}, all), [])
    assert.deepEqual(resolveDnsaddrSetting({ teranode: { dnsaddr: ['x.example'] } }, all), ['x.example'])
    assert.equal(resolveDnsaddrSetting({}, { mode: 'onion', hasTor: true }), undefined)
    assert.equal(resolveDnsaddrSetting({}, null), undefined)
  })
})

describe('http reads and SOCKS details', () => {
  it('httpGet refuses placeholder and non-public endpoints', async () => {
    const p = createDialPolicy({})
    assert.equal(await p.httpGet('ws://0.0.0.0:0', '/status'), null)
    assert.equal(await p.httpGet('ws://foo.invalid:8333', '/status'), null)
    assert.equal(await p.httpGet('ws://127.0.0.1:8333', '/status'), null)
    assert.equal(await p.httpGet('ws://192.168.1.5:8333', '/status'), null)
  })

  it('S3: a configured seed (trusted) on a private or loopback address is still read when Tor is off', async () => {
    const srv = await web((req, res) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"bridges":[]}') })
    const port = srv.address().port
    const p = createDialPolicy({})
    const ep = `ws://127.0.0.1:${port - 1000}`
    assert.equal(await p.httpGet(ep, '/discover'), null, 'peer-supplied: refused')
    const res = await p.httpGet(ep, '/discover', { trusted: true })
    assert.ok(res && res.ok, 'operator-configured seed: read')
    assert.deepEqual(await res.json(), { bridges: [] })
    assert.equal(await p.httpGet('ws://0.0.0.0:0', '/discover', { trusted: true }), null, 'placeholders stay refused')
    assert.equal(await p.httpGet('ws://foo.invalid:8333', '/discover', { trusted: true }), null)
    srv.closeAllConnections(); srv.close()
  })

  it('torHttpGet has a total deadline: a server that trickles bytes is cut off', async () => {
    const srv = await web((req, res) => { res.writeHead(200); const t = setInterval(() => res.write('x'), 40); res.on('close', () => clearInterval(t)) })
    const socks = await startFakeSocks({ 'h.example:80': { port: srv.address().port } })
    const tor = createTorTransport({ socks: socks.address })
    const t0 = Date.now()
    await assert.rejects(tor.torHttpGet('http://h.example/', { timeoutMs: 400 }), /timeout/)
    assert.ok(Date.now() - t0 < 2000)
    await socks.close(); srv.closeAllConnections(); srv.close()
  })

  it('refuses a proxy that picks no authentication although isolation was requested', async () => {
    const socks = await startFakeSocks({ 'h.example:80': { port: 1 } }, { noAuthOnly: true })
    await assert.rejects(socksConnect({ host: '127.0.0.1', port: Number(socks.address.split(':')[1]) }, 'h.example', 80, { user: 'u', pass: 'p', requireAuth: true }), /no authentication/)
    await socks.close()
  })

  it('circuits are separated per destination as well as per purpose', async () => {
    const a = await web((req, res) => res.end('a'))
    const socks = await startFakeSocks({ 'one.example:80': { port: a.address().port }, 'two.example:80': { port: a.address().port } })
    const tor = createTorTransport({ socks: socks.address })
    await tor.torHttpGet('http://one.example/'); await tor.torHttpGet('http://two.example/')
    assert.notEqual(socks.requests[0].creds.user, socks.requests[1].creds.user)
    await socks.close(); a.close()
  })
})
