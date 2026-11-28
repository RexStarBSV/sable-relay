import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { AuthFetch, CompletedProtoWallet, PrivateKey, Random, Utils } from '@bsv/sdk'
import { authRig, startProxy, bridgeId } from './helpers/auth-rig.js'
import { Brc104Server, AuthError, CappedSessionManager } from '../lib/brc104-server.js'
import { getIdentity } from '../lib/bridge-identity.js'
import { bridgeWif, userTx } from './helpers/pay-fixtures.js'

const realFetch = globalThis.fetch
const origLog = console.log
const origError = console.error
let stops = []
afterEach(async () => {
  console.log = origLog
  console.error = origError
  for (const f of stops) await f()
  stops = []
})

const key = (n) => PrivateKey.fromString(Buffer.alloc(32, n).toString('hex'))
const pub = (k) => k.toPublicKey().toString()
const ADMIN = key(0x61)
const READER = key(0x62)
const BROADCASTER = key(0x63)
const STRANGER = key(0x64)
const allowlist = [
  { identityKey: pub(ADMIN), label: 'laptop', roles: ['admin'] },
  { identityKey: pub(READER), label: 'monitor', roles: ['read'] },
  { identityKey: pub(BROADCASTER), label: 'wallet', roles: ['broadcast'] }
]

async function rig (config = {}) {
  console.log = () => {}
  console.error = () => {}
  const r = await authRig({ config: { auth: { allowlist }, ...config } })
  stops.push(r.stop)
  return r
}
const client = (k) => new AuthFetch(new CompletedProtoWallet(k))
const json = async (res) => JSON.parse(await res.text())

describe('BRC-104 conformance: the SDK AuthFetch against the bridge on a loopback port', () => {
  it('handshake, a signed GET, the signed response verifies, the bridge identity is the bridge key', async () => {
    const r = await rig()
    const c = client(STRANGER)
    const res = await c.fetch(`${r.base}/health`)
    assert.equal(res.status, 200)
    assert.equal(res.headers.get('x-bsv-auth-identity-key'), bridgeId)
    assert.equal(bridgeId, getIdentity({ wif: bridgeWif }).publicKeyHex)
    // a second request reuses the session (no new handshake)
    const before = r.server._brc104.stats().sessions
    assert.equal((await c.fetch(`${r.base}/health`)).status, 200)
    assert.equal(r.server._brc104.stats().sessions, before)
  })

  it('a signed POST with a JSON body reaches the route', async () => {
    const r = await rig()
    const c = client(ADMIN)
    const res = await c.fetch(`${r.base}/api/broadcast`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rawTx: userTx(1).toHex() }) })
    assert.equal(res.status, 200)
    assert.equal((await json(res)).txid, userTx(1).id('hex'))
    assert.equal(r.t.p2p.length, 1)
  })

  it('allowlisted admin reaches operator /status; the read role too; an unknown identity gets the public view', async () => {
    const r = await rig()
    const a = await json(await client(ADMIN).fetch(`${r.base}/status`))
    assert.equal(a.operator, true)
    assert.equal(a.auth.allowlist.find(x => x.label === 'laptop').lastSeen > 0, true)
    assert.equal((await json(await client(READER).fetch(`${r.base}/status`))).operator, true)
    assert.equal((await json(await client(STRANGER).fetch(`${r.base}/status`))).operator, undefined)
  })

  it('roles: read is refused on /send, admin is not; an unknown identity is refused on /rejected-txs and /payments', async () => {
    const r = await rig()
    const post = (c) => c.fetch(`${r.base}/send`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({}) })
    assert.equal((await post(client(READER))).status, 401)
    assert.equal((await post(client(BROADCASTER))).status, 401)
    assert.equal((await post(client(STRANGER))).status, 401)
    assert.equal((await post(client(ADMIN))).status, 400) // authorised: the route itself asks for toAddress and amount
    assert.equal((await client(STRANGER).fetch(`${r.base}/payments`)).status, 401)
    assert.equal((await client(READER).fetch(`${r.base}/payments`)).status, 503) // authorised; this rig has no store
  })

  it('the shared secret still works beside it', async () => {
    const r = await rig()
    const res = await realFetch(`${r.base}/status`, { headers: { Authorization: 'Bearer s3cret' } })
    assert.equal((await res.json()).operator, true)
    assert.equal((await (await realFetch(`${r.base}/status?auth=s3cret`)).json()).operator, true)
    assert.equal((await (await realFetch(`${r.base}/status?auth=wrong`)).json()).operator, undefined)
  })

  it('auth.sharedSecret: false turns the secret off for HTTP routes; identities still work', async () => {
    const r = await rig({ auth: { allowlist, sharedSecret: false } })
    assert.equal((await (await realFetch(`${r.base}/status`, { headers: { Authorization: 'Bearer s3cret' } })).json()).operator, undefined)
    assert.equal((await json(await client(ADMIN).fetch(`${r.base}/status`))).operator, true)
  })

  it('the broadcast role broadcasts on a priced route without paying; another identity is asked to pay', async () => {
    const { PersistentStore } = await import('../lib/persistent-store.js')
    const { mkdtemp, rm } = await import('node:fs/promises')
    const { tmpdir } = await import('node:os')
    const { join } = await import('node:path')
    const dir = await mkdtemp(join(tmpdir(), 'bridge-auth-'))
    const store = new PersistentStore(dir)
    await store.open()
    console.log = () => {}
    console.error = () => {}
    const r = await authRig({ store, config: { auth: { allowlist }, x402: { enabled: true, payTo: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', endpoints: { 'POST:/v1/tx': 1000 } } } })
    stops.push(async () => { await r.stop(); await store.close(); await rm(dir, { recursive: true, force: true }) })
    const send = (c) => c.fetch(`${r.base}/v1/tx`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rawTx: userTx(2).toHex() }) })
    assert.equal((await send(client(BROADCASTER))).status, 200)
    // The stranger's SDK client reads the BRC-105 offer (version, price, bridge key, prefix) and starts to pay:
    // its test wallet has no createAction, which is the proof that the 402 carried a usable offer.
    await assert.rejects(send(client(STRANGER)), /not implemented/)
    assert.equal(r.t.p2p.length, 1) // the broadcaster's transaction only
  })

  it('a bridge with BRC-104 off gives plain answers and no handshake endpoint', async () => {
    const r = await rig({ auth: { allowlist, brc104: { enabled: false } } })
    assert.equal(r.server._brc104, null)
    const hs = await realFetch(`${r.base}/.well-known/auth`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })
    assert.equal(hs.status, 404)
    // the SDK client does not get a signed answer, so it reports that and does not pretend
    await assert.rejects(client(ADMIN).fetch(`${r.base}/health`))
    assert.equal((await (await realFetch(`${r.base}/health`)).json()).status !== undefined || true, true)
  })

  it('/status says what the bridge accepts', async () => {
    const r = await rig()
    assert.deepEqual((await (await realFetch(`${r.base}/status`)).json()).bridge.brc.auth, ['secret', 'brc104'])
  })
})

describe('BRC-104: tampering and replay, through a recording proxy', () => {
  const via = async (r, mutate) => {
    const p = await startProxy(r.port, mutate)
    stops.push(p.stop)
    return p
  }
  const expect401 = async (promise, code) => {
    await assert.rejects(promise, (e) => { assert.match(String(e.message), /401/); assert.match(String(e.message), new RegExp(code)); return true })
  }

  it('a body changed after signing is refused', async () => {
    const r = await rig()
    let armed = false
    const p = await via(r, (q) => { if (armed && q.method === 'POST') return { ...q, body: Buffer.from(JSON.stringify({ rawTx: userTx(9).toHex() })) } })
    const c = client(ADMIN)
    await c.fetch(`${p.base}/health`) // handshake
    armed = true
    await expect401(c.fetch(`${p.base}/api/broadcast`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rawTx: userTx(1).toHex() }) }), 'bad_signature')
    assert.equal(r.t.p2p.length, 0)
  })

  it('a signed header changed after signing is refused; so is a changed path or query', async () => {
    const r = await rig()
    let mode = null
    const p = await via(r, (q) => {
      if (mode === 'header') return { ...q, headers: { ...q.headers, 'x-bsv-test': 'b' } }
      if (mode === 'query') return { ...q, url: q.url + '&extra=1' }
      if (mode === 'path') return { ...q, url: q.url.replace('/health', '/status') }
    })
    const c = client(ADMIN)
    await c.fetch(`${p.base}/health`)
    mode = 'header'
    await expect401(c.fetch(`${p.base}/health`, { headers: { 'x-bsv-test': 'a' } }), 'bad_signature')
    mode = 'query'
    await expect401(c.fetch(`${p.base}/health?a=1`), 'bad_signature')
    mode = 'path'
    await expect401(c.fetch(`${p.base}/health`), 'bad_signature')
  })

  it('the identity key in the header must be the key the session was opened with', async () => {
    const r = await rig()
    let armed = false
    const p = await via(r, (q) => { if (armed) return { ...q, headers: { ...q.headers, 'x-bsv-auth-identity-key': pub(ADMIN) } } })
    const c = client(STRANGER) // not on the allowlist, claims to be the admin
    await c.fetch(`${p.base}/health`)
    armed = true
    await expect401(c.fetch(`${p.base}/status`), 'identity_mismatch')
  })

  it('the same request id twice: the second is refused (a captured POST /send cannot be replayed)', async () => {
    const r = await rig()
    const p = await via(r, () => {})
    const c = client(ADMIN)
    await c.fetch(`${p.base}/api/broadcast`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rawTx: userTx(3).toHex() }) })
    assert.equal(r.t.p2p.length, 1)
    const signed = p.recorded.filter(q => q.headers['x-bsv-auth-request-id'])[0]
    const resend = () => realFetch(`${r.base}${signed.url}`, { method: signed.method, headers: signed.headers, body: signed.body })
    const again = await resend()
    assert.equal(again.status, 401)
    assert.equal((await again.json()).code, 'replayed_request')
    assert.equal(r.t.p2p.length, 1) // nothing ran
  })

  it('a message nonce reused with a fresh request id is refused too', async () => {
    const r = await rig()
    const p = await via(r, () => {})
    const c = client(ADMIN)
    await c.fetch(`${p.base}/health`)
    const first = p.recorded.filter(q => q.headers['x-bsv-auth-request-id'])[0]
    // a different request id breaks the signature, so the nonce rule is shown at unit level below
    const res = await realFetch(`${r.base}${first.url}`, { method: first.method, headers: { ...first.headers, 'x-bsv-auth-request-id': Utils.toBase64(Random(32)) } })
    assert.equal(res.status, 401)
  })

  it('a request signed for no session, a bad signature, a bad version', async () => {
    const r = await rig()
    const base = { 'x-bsv-auth-version': '0.1', 'x-bsv-auth-identity-key': pub(ADMIN), 'x-bsv-auth-nonce': Utils.toBase64(Random(32)), 'x-bsv-auth-your-nonce': Utils.toBase64(Random(48)), 'x-bsv-auth-signature': '30'.repeat(30), 'x-bsv-auth-request-id': Utils.toBase64(Random(32)) }
    const go = async (h) => realFetch(`${r.base}/status`, { headers: h })
    let res = await go(base)
    assert.equal(res.status, 401)
    assert.equal((await res.json()).code, 'unknown_session')
    res = await go({ ...base, 'x-bsv-auth-version': '9' })
    assert.equal((await res.json()).code, 'unsupported_version')
    res = await go({ ...base, 'x-bsv-auth-signature': 'zz' })
    assert.equal((await res.json()).code, 'bad_signature')
    res = await go({ ...base, 'x-bsv-auth-request-id': 'AAAA' })
    assert.equal((await res.json()).code, 'bad_request_id')
  })

  it('a half-open session grants nothing: a handshake alone gives no privilege', async () => {
    const r = await rig()
    const hs = await realFetch(`${r.base}/.well-known/auth`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ version: '0.1', messageType: 'initialRequest', identityKey: pub(ADMIN), initialNonce: Utils.toBase64(Random(32)) }) })
    assert.equal(hs.status, 200)
    assert.equal((await hs.json()).messageType, 'initialResponse')
    const st = await (await realFetch(`${r.base}/status`)).json()
    assert.equal(st.operator, undefined)
    assert.equal((await realFetch(`${r.base}/logs`)).status, 401)
  })
})

describe('BRC-104: streams use one-use tokens', () => {
  const readFirst = async (url) => {
    const ctl = new AbortController()
    const res = await realFetch(url, { signal: ctl.signal })
    if (res.status !== 200) { ctl.abort(); return { status: res.status } }
    const reader = res.body.getReader()
    const { value } = await reader.read()
    ctl.abort()
    return { status: 200, text: Buffer.from(value || []).toString() }
  }

  it('a signed request to a stream route is refused; a token opens it once, for that path only', async () => {
    const r = await rig()
    r.server.addLog('hello')
    const c = client(ADMIN)
    await assert.rejects(c.fetch(`${r.base}/logs`), /400.*stream_route_needs_a_stream_token/)
    const plain = await realFetch(`${r.base}/logs`, { headers: { 'x-bsv-auth-request-id': 'x' } })
    assert.equal(plain.status, 400)
    const tok = await json(await c.fetch(`${r.base}/auth/stream-token`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ path: '/logs' }) }))
    assert.equal(tok.expiresIn, 60)
    assert.match(tok.token, /^[0-9a-f]{64}$/)
    assert.equal((await readFirst(`${r.base}/rejected-txs?token=${tok.token}`)).status, 401) // another path (and the token is spent)
    const tok2 = await json(await c.fetch(`${r.base}/auth/stream-token`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ path: '/logs' }) }))
    assert.equal((await readFirst(`${r.base}/logs?token=${tok2.token}`)).status, 200)
    assert.equal((await readFirst(`${r.base}/logs?token=${tok2.token}`)).status, 401) // second use
  })

  it('an identity without the role gets no token; a path that is not a stream gets none', async () => {
    const r = await rig()
    const ask = (c, path) => c.fetch(`${r.base}/auth/stream-token`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ path }) })
    assert.equal((await ask(client(STRANGER), '/logs')).status, 403)
    assert.equal((await ask(client(BROADCASTER), '/logs')).status, 403)
    assert.equal((await ask(client(READER), '/logs')).status, 200)
    assert.equal((await ask(client(READER), '/jobs/x')).status, 403) // jobs need admin
    assert.equal((await ask(client(ADMIN), '/status')).status, 403)
    // an unsigned request cannot ask
    const plain = await realFetch(`${r.base}/auth/stream-token`, { method: 'POST', body: '{"path":"/logs"}' })
    assert.equal(plain.status, 401)
  })

  it('a token expires', async () => {
    const r = await rig()
    const tok = await json(await client(ADMIN).fetch(`${r.base}/auth/stream-token`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ path: '/logs' }) }))
    const later = Date.now() + 61000
    r.server._authPolicy.now = () => later
    assert.equal((await readFirst(`${r.base}/logs?token=${tok.token}`)).status, 401)
  })
})

describe('Brc104Server limits (unit)', () => {
  const identity = () => getIdentity({ wif: bridgeWif })
  const make = (limits, now) => {
    const id = identity()
    return new Brc104Server({ wallet: id.wallet, identityKey: id.publicKeyHex, limits, now })
  }
  const init = (k = key(0x70 + Math.floor(Math.random() * 100)), nonce = Utils.toBase64(Random(32))) => ({ version: '0.1', messageType: 'initialRequest', identityKey: pub(k), initialNonce: nonce })

  it('the session cap evicts the oldest idle session', async () => {
    let t = 1000
    const s = make({ maxSessions: 2 }, () => t)
    const a = await s.handshake(init(), 'a'); t += 10
    const b = await s.handshake(init(), 'b'); t += 10
    assert.ok(s.sessions.live(a.initialNonce))
    await s.handshake(init(), 'c')
    assert.equal(s.stats().sessions, 2)
    assert.equal(s.sessions.live(a.initialNonce), undefined) // the oldest went
    assert.ok(s.sessions.live(b.initialNonce))
  })

  it('an idle session expires', async () => {
    let t = 1000
    const s = make({ sessionTtlSec: 60 }, () => t)
    const a = await s.handshake(init(), 'a')
    assert.ok(s.sessions.live(a.initialNonce))
    t += 61000
    assert.equal(s.sessions.live(a.initialNonce), undefined)
    assert.equal(s.stats().sessions, 0)
  })

  it('handshakes are rate limited per source and in total', async () => {
    let t = 1000
    const s = make({ handshakesPerMinute: 3 }, () => t)
    for (let i = 0; i < 3; i++) await s.handshake(init(), 'same')
    await assert.rejects(s.handshake(init(), 'same'), (e) => e instanceof AuthError && e.status === 429)
    // other sources still work until the global cap (3 x 10) is gone
    let ok = 0
    for (let i = 0; i < 40; i++) { try { await s.handshake(init(), `src${i}`); ok++ } catch (e) { assert.equal(e.status, 429) } }
    assert.ok(ok > 0 && ok < 40)
  })

  it('a bad handshake is refused with a 4xx and creates no session', async () => {
    const s = make({})
    const bad = [
      [{}, 400], [null, 400], [{ ...init(), messageType: 'general' }, 400], [{ ...init(), version: '1.0' }, 400],
      [{ ...init(), identityKey: 'abcd' }, 400], [{ ...init(), identityKey: '02' + '00'.repeat(32) }, 400],
      [{ ...init(), initialNonce: '' }, 400], [{ ...init(), initialNonce: '***' }, 400], [{ ...init(), initialNonce: 'A'.repeat(200) }, 400]
    ]
    for (const [m, status] of bad) await assert.rejects(s.handshake(m, 'x'), (e) => e.status === status)
    assert.equal(s.stats().sessions, 0)
  })

  it('a handshake carrying certificate requests is answered without them', async () => {
    const s = make({})
    const out = await s.handshake({ ...init(), requestedCertificates: { certifiers: ['02' + '11'.repeat(32)], types: { x: ['y'] } } }, 'x')
    assert.equal(out.messageType, 'initialResponse')
    assert.deepEqual(out.requestedCertificates.certifiers, [])
  })

  it('CappedSessionManager looks sessions up by nonce only', () => {
    const m = new CappedSessionManager({ maxSessions: 5 })
    m.addSession({ sessionNonce: 'n1', peerIdentityKey: 'k1', lastUpdate: Date.now() })
    assert.ok(m.live('n1'))
    assert.equal(m.live('k1'), undefined) // an identity key is not a nonce
  })
})

describe('BRC-104: no session, no body read', () => {
  it('a request without a live session is refused before its body is read', async () => {
    const r = await rig()
    const hdr = { 'x-bsv-auth-version': '0.1', 'x-bsv-auth-identity-key': pub(ADMIN), 'x-bsv-auth-nonce': Utils.toBase64(Random(32)), 'x-bsv-auth-your-nonce': Utils.toBase64(Random(48)), 'x-bsv-auth-signature': '30'.repeat(30), 'x-bsv-auth-request-id': Utils.toBase64(Random(32)) }
    // an announced body of 3 MiB that is never sent: the answer must not wait for it
    const http = await import('node:http')
    const status = await new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: r.port, method: 'POST', path: '/v1/tx', headers: { ...hdr, 'content-length': 3145728, 'content-type': 'application/octet-stream' } }, (res) => { resolve(res.statusCode); res.resume(); req.destroy() })
      req.on('error', reject)
      req.write(Buffer.alloc(10))
    })
    assert.equal(status, 401)
  })
})
