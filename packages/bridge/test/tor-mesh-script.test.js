import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { PeerManager } from '../lib/peer-manager.js'
import { startFakeSocks } from './helpers/fake-socks.js'
import { runMeshChecks, makeIdentity } from '../../../scripts/tor-mesh-test.mjs'

const ONION_HOST = 'lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion'

// Stage 1: the same checks the operator-run script makes, against a fake SOCKS server instead of Tor.
describe('scripts/tor-mesh-test.mjs checks (offline, fake SOCKS)', () => {
  it('passes handshake, announce, 10 pings and reconnect', async () => {
    const idA = makeIdentity('ws://0.0.0.0:0')
    const idB = makeIdentity('ws://0.0.0.0:0')
    const serverPm = new PeerManager()
    await serverPm.startServer({
      port: 0,
      host: '127.0.0.1',
      pubkeyHex: idB.pubkeyHex,
      endpoint: 'ws://0.0.0.0:0',
      handshake: idB.handshake,
      registeredPubkeys: new Set([idA.pubkeyHex, idB.pubkeyHex])
    })
    const listenPort = serverPm._server.address().port
    const socks = await startFakeSocks({ [`${ONION_HOST}:8333`]: { port: listenPort } })
    const logs = []
    const { pass, results } = await runMeshChecks({
      socks: socks.address, onionHost: ONION_HOST, listenPort, serverPm, idA, idB, log: (m) => logs.push(m), connectWaitMs: 8000
    })
    assert.equal(pass, true, JSON.stringify(results) + logs.join('\n'))
    assert.deepEqual(results.map(r => r.name), ['handshake over the onion', 'announce received over the onion', '10 pings answered', 'reconnect after the Tor stream is cut'])
    assert.ok(socks.requests.length >= 2, 'the reconnect went through the proxy too')
    assert.ok(socks.requests.every(r => r.name === ONION_HOST && r.atyp === 3))
    await serverPm.shutdown(); await socks.close()
  })
})
