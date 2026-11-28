import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  buildNotRegisteredError,
  shouldRemind,
  REGISTRATION_NOTICE,
  DEFAULT_REMIND_INTERVAL_MS
} from '../lib/registration-notice.js'

test('buildNotRegisteredError is wire-compatible (type + error preserved)', () => {
  const e = buildNotRegisteredError()
  assert.equal(e.type, 'error')
  assert.equal(e.error, 'not_registered')
  // Enriched guidance fields are additive — old nodes ignore them.
  assert.equal(e.action, 'beacon_register')
  assert.equal(typeof e.reason, 'string')
  assert.match(e.hint, /relay-bridge register/)
})

test('REGISTRATION_NOTICE is frozen (cannot be mutated at runtime)', () => {
  assert.throws(() => { REGISTRATION_NOTICE.hint = 'x' }, TypeError)
})

test('shouldRemind fires once, then throttles within the interval', () => {
  const state = new Map()
  const t0 = 1_000_000
  assert.equal(shouldRemind(state, 'pkA', t0), true, 'first call fires')
  assert.equal(shouldRemind(state, 'pkA', t0 + 1000), false, 'second call within interval throttled')
  assert.equal(shouldRemind(state, 'pkA', t0 + DEFAULT_REMIND_INTERVAL_MS), true, 'fires again after interval elapses')
})

test('shouldRemind throttles per key independently', () => {
  const state = new Map()
  const t0 = 5_000_000
  assert.equal(shouldRemind(state, 'pkA', t0), true)
  assert.equal(shouldRemind(state, 'pkB', t0), true, 'a different key is not throttled by pkA')
  assert.equal(shouldRemind(state, 'pkA', t0), false)
})
