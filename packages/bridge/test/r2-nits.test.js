import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { isPublicEndpoint } from '../lib/ip-diversity.js'
import { resolveLeafMode } from '../lib/personal-mode.js'
import { anonymousStatus } from '../lib/anonymous-view.js'

const pub = (h) => isPublicEndpoint(`ws://${h}:8333`)
const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'

describe('R2 nits and S5', () => {
  it('more reserved IPv6 ranges are refused', () => {
    for (const h of ['[fec0::1]', '[100::1]', '[2002:7f00:1::1]', '[2002:0a00:1::1]', '[::ffff:0:7f00:1]', '[::ffff:7f00:1]']) assert.equal(pub(h), false, h)
    for (const h of ['[2002:0808:0808::1]', '[::ffff:8.8.8.8]', '[2606:4700::1111]']) assert.equal(pub(h), true, h)
  })
  it('allowClearDial warning is not in the anonymous /status', () => {
    const r = resolveLeafMode({ endpoint: ONION, tor: { allowClearDial: true } })
    assert.equal(r.securityWarnings.length, 1)
    const anon = anonymousStatus({ bridge: { pubkeyHex: 'aa', warnings: r.securityWarnings }, peers: {} })
    assert.equal('warnings' in anon.bridge, false)
  })
  it('S5: a front that dials directly gets a warning; all-Tor dials silence it', () => {
    const front = { endpoint: 'wss://front.example.org:8333', trustedInboundSources: ['10.0.0.5'] }
    assert.equal(resolveLeafMode(front).securityWarnings.length, 1)
    assert.equal(resolveLeafMode(front).startupError, undefined)
    assert.equal(resolveLeafMode({ ...front, tor: { socks: '127.0.0.1:9050', dial: 'all' } }).securityWarnings.length, 0)
    assert.equal(resolveLeafMode({ endpoint: 'wss://plain.example.org:8333' }).securityWarnings.length, 0)
  })
})
