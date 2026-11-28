import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { PrivateKey } from '@bsv/sdk'
import { PeerManager } from '../lib/peer-manager.js'
import { createHandshake } from '../lib/handshake.js'
import { checkEndpoint } from '../lib/check-endpoint.js'
import { createDialPolicy } from '../lib/dial-policy.js'
import { startFakeSocks } from './helpers/fake-socks.js'

const ONION = 'lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion'

async function bridge (key, registered) {
  const pub = key.toPublicKey().toString()
  const pm = new PeerManager()
  await pm.startServer({ port: 0, host: '127.0.0.1', pubkeyHex: pub, endpoint: 'ws://x.example:1', handshake: createHandshake({ wif: key.toWif(), pubkeyHex: pub, endpoint: 'ws://x.example:1' }), registeredPubkeys: new Set(registered ?? [pub]) })
  return { pm, pub, port: pm._server.address().port }
}

describe('check-endpoint', () => {
  it('passes when the endpoint answers with our own key', async () => {
    const key = PrivateKey.fromRandom()
    const b = await bridge(key)
    const r = await checkEndpoint(`ws://127.0.0.1:${b.port}`, { pubkeyHex: b.pub, timeoutMs: 3000 })
    assert.equal(r.ok, true)
    await b.pm.shutdown()
  })

  it('fails when a different bridge answers', async () => {
    const mine = PrivateKey.fromRandom().toPublicKey().toString()
    const other = PrivateKey.fromRandom()
    const b = await bridge(other, [mine, other.toPublicKey().toString()])
    const r = await checkEndpoint(`ws://127.0.0.1:${b.port}`, { pubkeyHex: mine, timeoutMs: 3000 })
    assert.equal(r.ok, false)
    assert.match(r.error, /different bridge/)
    await b.pm.shutdown()
  })

  it('fails when nothing listens, and for an onion with no Tor or a placeholder', async () => {
    const pub = PrivateKey.fromRandom().toPublicKey().toString()
    assert.equal((await checkEndpoint('ws://127.0.0.1:1', { pubkeyHex: pub, timeoutMs: 2000 })).ok, false)
    const noTor = await checkEndpoint(`ws://${ONION}:8333`, { pubkeyHex: pub, dialPolicy: createDialPolicy({}) })
    assert.match(noTor.error, /needs Tor/)
    assert.match((await checkEndpoint('ws://0.0.0.0:0', { pubkeyHex: pub })).error, /placeholder/)
  })

  it('an onion endpoint is checked through the SOCKS proxy', async () => {
    const key = PrivateKey.fromRandom()
    const b = await bridge(key)
    const socks = await startFakeSocks({ [`${ONION}:8333`]: { port: b.port } })
    const policy = createDialPolicy({ socks: socks.address })
    const r = await checkEndpoint(`ws://${ONION}:8333`, { pubkeyHex: b.pub, dialPolicy: policy, timeoutMs: 3000 })
    assert.equal(r.ok, true)
    assert.equal(socks.requests[0].name, ONION)
    await b.pm.shutdown(); await socks.close()
  })
})
