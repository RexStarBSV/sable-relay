import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { PrivateKey } from '@bsv/sdk'
import { resolveLeafMode } from '../lib/personal-mode.js'
import { StatusServer } from '../lib/status-server.js'

const ONION = 'ws://lbtgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztgmztmn5ad.onion:8333'
const base = { endpoint: ONION }

describe('M1: an onion-only bridge must not dial clearnet peers directly', () => {
  it('refuses to start with no Tor, dial onion, or dial off', () => {
    for (const tor of [undefined, {}, { socks: '127.0.0.1:9050' }, { socks: '127.0.0.1:9050', dial: 'onion' }, { dial: 'off' }]) {
      const m = resolveLeafMode({ ...base, ...(tor ? { tor } : {}) })
      assert.equal(m.onionOnly, true)
      assert.match(m.startupError || '', /tor\.dial/, JSON.stringify(tor))
    }
  })
  it('dial all without socks is not enough', () => {
    assert.ok(resolveLeafMode({ ...base, tor: { dial: 'all' } }).startupError)
  })
  it('dial all with socks starts, no warning', () => {
    const m = resolveLeafMode({ ...base, tor: { dial: 'all', socks: '127.0.0.1:9050' } })
    assert.equal(m.startupError, undefined)
    assert.deepEqual(m.securityWarnings, [])
  })
  it('the explicit opt-out starts with a loud warning', () => {
    const m = resolveLeafMode({ ...base, tor: { allowClearDial: true } })
    assert.equal(m.startupError, undefined)
    assert.equal(m.securityWarnings.length, 1)
    assert.match(m.securityWarnings[0], /home address|IP address/i)
  })
  it('only a strict true counts as the opt-out', () => {
    assert.ok(resolveLeafMode({ ...base, tor: { allowClearDial: 'yes' } }).startupError)
  })
  it('a clearnet or leaf bridge is untouched', () => {
    assert.equal(resolveLeafMode({ endpoint: 'ws://relay.example.org:8333' }).startupError, undefined)
    assert.equal(resolveLeafMode({ endpoint: ONION, leafMode: true }).startupError, undefined)
  })
})

describe('M1: the opt-out warning shows in the authenticated /status only (N5)', () => {
  const k = PrivateKey.fromRandom()
  const config = { wif: k.toWif(), pubkeyHex: k.toPublicKey().toString(), endpoint: ONION }
  const ss = new StatusServer({ config, securityWarnings: ['clear dial allowed'] })
  const srv = http.createServer((req, res) => ss.handleRestricted(req, res))
  const ready = new Promise(r => srv.listen(0, '127.0.0.1', r))
  after(() => srv.close())
  it('anonymous status does not carry bridge.warnings; the full status does', async () => {
    await ready
    const body = await new Promise((resolve, reject) => http.get({ host: '127.0.0.1', port: srv.address().port, path: '/status' }, (res) => { let b = ''; res.on('data', d => { b += d }); res.on('end', () => resolve(b)) }).on('error', reject))
    assert.equal('warnings' in JSON.parse(body).bridge, false)
    assert.deepEqual((await ss.getStatus({ authenticated: true })).bridge.warnings, ['clear dial allowed'])
  })
})
