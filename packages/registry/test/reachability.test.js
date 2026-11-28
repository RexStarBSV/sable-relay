import { test } from 'node:test'
import assert from 'node:assert/strict'
import { PrivateKey, P2PKH, Transaction } from '@bsv/sdk'
import {
  manifestCarrierScript, registryMarkerScript, registryMarkerScriptHash, buildReachabilityTx,
  recordPublishedToken, readPublishedTokens
} from '../lib/reachability.js'

// In-memory stand-in for PersistentStore's meta API (getMeta/putMeta).
function fakeStore () {
  const m = new Map()
  return {
    async putMeta (k, v) { m.set(k, v) },
    async getMeta (k, d = null) { return m.has(k) ? m.get(k) : d }
  }
}

// Minimal OP_RETURN push reader (mirrors the companion wallet _op_return_pushes) to pull the token back out.
function opReturnPushes (bytes) {
  if (bytes[0] !== 0x00 || bytes[1] !== 0x6a) return null
  const out = []
  let i = 2
  while (i < bytes.length) {
    const op = bytes[i]; i++
    let len
    if (op >= 1 && op <= 0x4b) len = op
    else if (op === 0x4c) { len = bytes[i]; i += 1 }
    else if (op === 0x4d) { len = bytes[i] | (bytes[i + 1] << 8); i += 2 }
    else if (op === 0x4e) { len = bytes[i] | (bytes[i + 1] << 8) | (bytes[i + 2] << 16) | (bytes[i + 3] << 24); i += 4 }
    else break
    out.push(Buffer.from(bytes.slice(i, i + len))); i += len
  }
  return out
}

// The exact bytes the companion wallet reachability publisher produces — this test IS the cross-language contract.
const MARKER_HEX = '006a08544b524d52454731'
const MARKER_HASH = '6f33820d5cb3f85c23bdd46daeea10bc197c3ef2c93f9a51b6e2e5bdedab49ce'

test('marker script + script-hash match the companion wallet byte-for-byte', () => {
  assert.equal(Buffer.from(registryMarkerScript().toBinary()).toString('hex'), MARKER_HEX)
  assert.equal(registryMarkerScriptHash(), MARKER_HASH)
})

test('carrier round-trips the TKRM1 tag + token', () => {
  const token = 'eyJ2IjoxfQ.3045deadbeef'
  const pushes = opReturnPushes(Buffer.from(manifestCarrierScript(token).toBinary()))
  assert.equal(pushes[0].toString('utf8'), 'TKRM1')
  assert.equal(pushes[1].toString('ascii'), token)
})

test('carrier handles a ~750-byte token (PUSHDATA2)', () => {
  const token = 'x'.repeat(700) + '.3045deadbeef'
  const pushes = opReturnPushes(Buffer.from(manifestCarrierScript(token).toBinary()))
  assert.equal(pushes[1].toString('ascii'), token)
})

test('buildReachabilityTx builds a valid 3-output tx carrying the token', async () => {
  const priv = PrivateKey.fromRandom()
  const wif = priv.toWif()
  const addr = priv.toPublicKey().toAddress()
  // a source tx with one P2PKH output to fund the publish
  const src = new Transaction()
  src.addOutput({ lockingScript: new P2PKH().lock(addr), satoshis: 100000 })
  const rawHex = src.toHex()
  const token = 'eyJ2IjoxfQ.3045deadbeef'

  const { txHex, txid } = await buildReachabilityTx({
    wif, token, utxos: [{ tx_hash: src.id('hex'), tx_pos: 0, value: 100000, rawHex }]
  })
  const tx = Transaction.fromHex(txHex)
  assert.equal(tx.outputs.length, 3)
  assert.equal(tx.outputs[0].satoshis, 0) // TKRM1 carrier
  assert.equal(tx.outputs[1].satoshis, 0) // TKRMREG1 marker
  assert.ok(tx.outputs[2].satoshis > 0) // change back to operator
  // carrier + marker survive into the built tx
  const pushes = opReturnPushes(Buffer.from(tx.outputs[0].lockingScript.toBinary()))
  assert.equal(pushes[0].toString('utf8'), 'TKRM1')
  assert.equal(pushes[1].toString('ascii'), token)
  assert.equal(Buffer.from(tx.outputs[1].lockingScript.toBinary()).toString('hex'), MARKER_HEX)
  assert.equal(typeof txid, 'string')
})

test('buildReachabilityTx rejects a malformed token and empty utxos', async () => {
  const wif = PrivateKey.fromRandom().toWif()
  await assert.rejects(() => buildReachabilityTx({ wif, utxos: [{ tx_hash: 'x', tx_pos: 0, value: 1, rawHex: '00' }], token: 'no-dot' }))
  await assert.rejects(() => buildReachabilityTx({ wif, utxos: [], token: 'a.b' }))
})

test('record/readPublishedTokens round-trips, dedups, and caps', async () => {
  const store = fakeStore()
  await recordPublishedToken(store, 'a.sig', 'txA', 1)
  await recordPublishedToken(store, 'b.sig', 'txB', 2)
  await recordPublishedToken(store, 'a.sig', 'txA2', 3) // re-publish of same token → dedup, moved to newest
  assert.deepEqual(await readPublishedTokens(store), ['b.sig', 'a.sig'])
  // cap at 50: push 60, keep the last 50
  for (let i = 0; i < 60; i++) await recordPublishedToken(store, `t${i}.sig`, `tx${i}`, 100 + i)
  const tokens = await readPublishedTokens(store)
  assert.equal(tokens.length, 50)
  assert.equal(tokens[tokens.length - 1], 't59.sig')
  assert.ok(!tokens.includes('t9.sig')) // oldest dropped
})
