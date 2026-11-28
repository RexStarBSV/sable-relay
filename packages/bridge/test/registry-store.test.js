import { describe, it, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { rmSync, writeFileSync, mkdtempSync } from 'node:fs'
import { loadRegistry, saveRegistry } from '../lib/registry-store.js'

describe('registry-store', () => {
  let dir
  const paths = []
  function tmpPath () {
    if (!dir) dir = mkdtempSync(join(tmpdir(), 'reg-'))
    const p = join(dir, `registry-${paths.length}.json`)
    paths.push(p)
    return p
  }
  afterEach(() => { if (dir) { try { rmSync(dir, { recursive: true, force: true }) } catch {} ; dir = null; paths.length = 0 } })

  it('loadRegistry returns empty on a missing file (never throws)', () => {
    const r = loadRegistry(join(tmpdir(), 'does-not-exist-' + Date.now() + '.json'))
    assert.deepEqual(r.pubkeys, [])
    assert.deepEqual(r.peers, [])
    assert.equal(r.savedAt, null)
  })

  it('save then load round-trips pubkeys + peers', () => {
    const p = tmpPath()
    const pubkeys = new Set(['aa', 'bb', 'cc'])
    const peers = [{ pubkeyHex: 'aa', endpoint: 'ws://a:8333' }, { pubkeyHex: 'bb', endpoint: 'ws://b:8333' }]
    assert.equal(saveRegistry(p, pubkeys, peers), true)
    const r = loadRegistry(p)
    assert.deepEqual(r.pubkeys.sort(), ['aa', 'bb', 'cc'])
    assert.equal(r.peers.length, 2)
    assert.equal(r.peers[0].endpoint, 'ws://a:8333')
    assert.equal(typeof r.savedAt, 'number')
  })

  it('dedupes pubkeys and drops malformed peer entries on save', () => {
    const p = tmpPath()
    saveRegistry(p, ['aa', 'aa', 'bb'], [{ pubkeyHex: 'aa', endpoint: 'ws://a:8333' }, { pubkeyHex: 'x' }, null, { endpoint: 'ws://y' }])
    const r = loadRegistry(p)
    assert.deepEqual(r.pubkeys.sort(), ['aa', 'bb'])
    assert.equal(r.peers.length, 1) // only the well-formed one survives
  })

  it('loadRegistry tolerates corrupt JSON', () => {
    const p = tmpPath()
    writeFileSync(p, '{ not valid json')
    const r = loadRegistry(p)
    assert.deepEqual(r.pubkeys, [])
    assert.deepEqual(r.peers, [])
  })
})
