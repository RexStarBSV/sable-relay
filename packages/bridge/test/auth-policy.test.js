import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { AuthPolicy, parseAllowlist, routeRoles, isStreamPath } from '../lib/auth-policy.js'

const K = (n) => '02' + n.repeat(32)
const ADMIN = K('aa')
const READ = K('bb')
const BC = K('cc')
const NONE = K('dd')
const cfg = () => ({ auth: { allowlist: [
  { identityKey: ADMIN, label: 'a', roles: ['admin'] },
  { identityKey: READ, label: 'r', roles: ['read'] },
  { identityKey: BC, label: 'b', roles: ['broadcast'] }
] } })

// [method, path, admin, read, broadcast, unknown]
const MATRIX = [
  ['GET', '/status', true, true, false],
  ['GET', '/logs', true, true, false],
  ['GET', '/rejected-txs', true, true, true],
  ['GET', '/payments', true, true, false],
  ['POST', '/broadcast', true, false, true],
  ['POST', '/api/broadcast', true, false, true],
  ['POST', '/v1/tx', true, false, true],
  ['POST', '/v1/txs', true, false, true],
  ['POST', '/send', true, false, false],
  ['POST', '/fund', true, false, false],
  ['POST', '/register', true, false, false],
  ['POST', '/deregister', true, false, false],
  ['POST', '/connect', true, false, false],
  ['POST', '/publish-reachability', true, false, false],
  ['PATCH', '/x402', true, false, false],
  ['POST', '/payments/sweep', true, false, false],
  ['POST', '/scan-address', true, false, false],
  ['POST', '/rebuild-inscription-index', true, false, false],
  ['GET', '/jobs/job_1', true, false, false],
  ['GET', '/x402', true, false, false]
]

describe('auth policy: roles against routes', () => {
  it('each role against each protected route; an unknown identity gets nothing', () => {
    const p = new AuthPolicy(cfg())
    for (const [m, path, a, r, b] of MATRIX) {
      assert.equal(p.allows(ADMIN, m, path), a, `admin ${m} ${path}`)
      assert.equal(p.allows(READ, m, path), r, `read ${m} ${path}`)
      assert.equal(p.allows(BC, m, path), b, `broadcast ${m} ${path}`)
      assert.equal(p.allows(NONE, m, path), false, `unknown ${m} ${path}`)
    }
  })

  it('the key is matched in lower case; a malformed or role-less entry is dropped', () => {
    const { map, dropped } = parseAllowlist([
      { identityKey: ADMIN.toUpperCase(), roles: ['admin'] },
      { identityKey: 'nope', roles: ['admin'] },
      { identityKey: READ, roles: [] },
      { identityKey: BC, roles: ['superuser'] },
      null, 'x'
    ])
    assert.equal(map.size, 1)
    assert.equal(dropped, 5)
    assert.ok(map.has(ADMIN))
  })

  it('a config edited in memory is seen on the next call', () => {
    const c = cfg()
    const p = new AuthPolicy(c)
    assert.equal(p.allows(NONE, 'POST', '/send'), false)
    c.auth.allowlist = [{ identityKey: NONE, roles: ['admin'] }]
    assert.equal(p.allows(NONE, 'POST', '/send'), true)
  })

  it('stream routes and role tables', () => {
    assert.equal(isStreamPath('/logs'), true)
    assert.equal(isStreamPath('/jobs/x'), true)
    assert.equal(isStreamPath('/blocks'), false)
    assert.deepEqual(routeRoles('GET', '/rejected-txs'), ['read', 'broadcast'])
    assert.deepEqual(routeRoles('POST', '/send'), [])
  })
})

describe('auth policy: stream tokens', () => {
  it('single use, bound to the path, expiring, and bound to a role that still holds', () => {
    let t = 1000
    const c = cfg()
    const p = new AuthPolicy(c, { now: () => t })
    const a = p.issueStreamToken(ADMIN, '/logs')
    assert.equal(a.expiresIn, 60)
    assert.equal(p.consumeStreamToken(a.token, '/logs'), ADMIN)
    assert.equal(p.consumeStreamToken(a.token, '/logs'), null) // single use
    const b = p.issueStreamToken(ADMIN, '/logs')
    assert.equal(p.consumeStreamToken(b.token, '/rejected-txs'), null) // path bound, and spent
    assert.equal(p.consumeStreamToken(b.token, '/logs'), null)
    const e = p.issueStreamToken(READ, '/logs')
    t += 61000
    assert.equal(p.consumeStreamToken(e.token, '/logs'), null) // expired
    const f = p.issueStreamToken(READ, '/logs')
    c.auth.allowlist = [] // role revoked after issue
    assert.equal(p.consumeStreamToken(f.token, '/logs'), null)
  })

  it('no token for a non-stream path, for an identity without the role, or past the cap', () => {
    const p = new AuthPolicy(cfg())
    assert.equal(p.issueStreamToken(ADMIN, '/status'), null)
    assert.equal(p.issueStreamToken(NONE, '/logs'), null)
    assert.equal(p.issueStreamToken(BC, '/logs'), null)
    assert.ok(p.issueStreamToken(BC, '/rejected-txs'))
    let n = 0
    for (let i = 0; i < 1100; i++) if (p.issueStreamToken(ADMIN, '/logs')) n++
    assert.ok(n <= 1000)
  })

  it('summary lists labels, roles and last seen', () => {
    let t = 5
    const p = new AuthPolicy(cfg(), { now: () => t })
    p.touch(READ)
    p.touch(NONE) // not on the list: not recorded
    const s = p.summary()
    assert.equal(s.length, 3)
    assert.equal(s.find(x => x.identityKey === READ).lastSeen, 5)
    assert.equal(s.find(x => x.identityKey === ADMIN).lastSeen, null)
  })
})
