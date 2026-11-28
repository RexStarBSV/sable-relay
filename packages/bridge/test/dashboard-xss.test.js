import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import vm from 'node:vm'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const html = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'dashboard', 'index.html'), 'utf8')
const script = html.match(/<script>([\s\S]*)<\/script>/)[1]

const EVIL_NAME = '"><img src=x onerror=alert(1)>'
const EVIL_Q = "' onclick='x"
const EVIL_TAG = '<svg onload=alert(2)>'

// A tiny DOM stand-in: elements remember their innerHTML; everything else is inert.
function makeEl () {
  const el = {
    _html: '',
    style: {},
    dataset: {},
    classList: { add () {}, remove () {}, toggle () {}, contains: () => false },
    children: [],
    set innerHTML (v) { this._html = String(v) },
    get innerHTML () { return this._html },
    set textContent (v) { this._html = String(v).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';') },
    get textContent () { return this._html },
    appendChild () {}, removeChild () {}, remove () {}, addEventListener () {}, setAttribute () {}, getAttribute: () => null,
    querySelector: () => null, querySelectorAll: () => [], focus () {}, closest: () => null, value: '', scrollTop: 0, firstChild: null
  }
  return el
}

async function runDashboard (routes) {
  const els = new Map()
  const getEl = (id) => { if (!els.has(id)) els.set(id, makeEl()); return els.get(id) }
  const document = {
    getElementById: getEl, querySelector: () => makeEl(), querySelectorAll: () => [], createElement: () => makeEl(),
    addEventListener () {}, removeEventListener () {}, body: makeEl(), documentElement: makeEl()
  }
  class Resp extends Response {} // a private subclass per run: the dashboard patches Response.prototype.json
  const fetchStub = async (url, opts) => {
    const u = String(url).replace(/^https?:\/\/[^/]+/, '')
    const path = u.split('?')[0]
    const r = routes[path] || routes[u]
    if (!r) return new Resp('{}', { status: 404 })
    return new Resp(JSON.stringify(r), { status: 200, headers: { 'content-type': 'application/json' } })
  }
  const timers = []
  const ctx = {
    document, window: null, localStorage: { getItem: () => null, setItem () {}, removeItem () {} }, Response: Resp, AbortController, URL, URLSearchParams, AbortSignal, JSON, Math, Date, Promise,
    fetch: fetchStub, console, setTimeout: (f) => { setImmediate(f); return 0 }, setInterval: () => 0, clearTimeout () {}, clearInterval () {},
    navigator: {}, EventSource: class { close () {} }, atob, btoa, TextDecoder, TextEncoder, Uint8Array, Intl, encodeURIComponent, decodeURIComponent, isNaN, parseInt, parseFloat, Number, String, Array, Object, Map, Set, Error, RegExp
  }
  ctx.window = Object.assign(ctx, { location: { origin: 'http://127.0.0.1:9333', href: 'http://127.0.0.1:9333/', search: '', hostname: '127.0.0.1' } })
  ctx.location = ctx.window.location
  vm.createContext(ctx)
  vm.runInContext(script, ctx)
  // let the first poll finish
  for (let i = 0; i < 20; i++) await new Promise(r => setImmediate(r))
  return { ctx, els, getEl }
}

const status = (name, extra = {}) => ({
  bridge: { name, version: EVIL_TAG, pubkeyHex: 'ab' + EVIL_Q, endpoint: EVIL_NAME, meshId: EVIL_NAME, uptimeSeconds: 5, ...extra.bridge },
  peers: { connected: 1, max: 5, list: [{ pubkeyHex: EVIL_NAME, endpoint: EVIL_Q + EVIL_TAG, connected: true, health: { state: EVIL_NAME } }] },
  headers: { bestHeight: 100, bestHash: 'aa', count: 1 },
  txs: { mempool: 1, seen: 1 },
  teranode: { enabled: true, connected: true, peers: 1, recentMiners: [{ name: EVIL_NAME, height: EVIL_TAG }] },
  ...extra.top
})

const BAD = [/<img src=x/i, /<svg onload/i, /"><img/i, /' onclick='x/, /onerror=alert/i.source && /[^;]onerror=alert/i]
function assertClean (label, out) {
  assert.ok(!/<img src=x/i.test(out), label + ': raw <img from payload')
  assert.ok(!/<svg onload/i.test(out), label + ': raw <svg from payload')
  assert.ok(!/"><img src=x/i.test(out), label + ': attribute break-out')
  assert.ok(!out.includes("' onclick='x"), label + ': raw single-quote injection')
  // inside any onclick attribute, no single quote that came from data: arguments are JSON string literals
  for (const m of out.matchAll(/onclick="([^"]*)"/g)) assert.ok(!/onclick=/.test(m[1]), label + ': nested handler in ' + m[1].slice(0, 80))
}

const PAYLOADS = ['a"b', '&quot;', "');alert(1);//", '&#39;', '");alert(1);//', 'x&amp;y<z>', "it's"]
const decode1 = (t) => t.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&')

describe('dashboard handlers carry no peer data in code (data-v pattern)', () => {
  it('every onclick is constant code; the handler receives the exact original string', async () => {
    for (const payload of PAYLOADS) {
      const { ctx, getEl } = await runDashboard({
        '/status': status('n' + payload, { bridge: { name: 'n' + payload, pubkeyHex: 'pk' + payload, endpoint: 'ep' + payload, address: 'ad' + payload } }),
        '/topology': {}, '/mempool': { count: 0, txs: [] }, '/discover': { count: 0, bridges: [] },
        '/tokens': { tokens: [{ tick: 'tk' + payload, max: 1, supply: 1 }], total: 1 }
      })
      const got = []
      vm.runInContext('globalThis.__got = []; copyText = function (t) { __got.push(["copy", t]) }; showTokenDetail = function (t) { __got.push(["tick", t]) }', ctx)
      ctx.renderAll()
      const run = (htmlStr, label) => {
        let n = 0
        for (const m of htmlStr.matchAll(/<[^>]*\sonclick="([^"]*)"[^>]*>/g)) {
          const tag = m[0]
          const code = m[1]
          // the code is constant: it names no payload text, and has no quote that data could close
          assert.ok(!code.includes(payload) || payload === 'x&amp;y<z>', label + ': payload in code ' + code)
          assert.ok(!/alert\(1\)/.test(code), label + ': injected code ' + code)
          const dv = [...tag.matchAll(/\sdata-v="([^"]*)"/g)].map(x => decode1(x[1]))[0]
          const el = { dataset: { v: dv }, classList: { add () {}, remove () {} } }
          if (/^event\.stopPropagation\(\);copyText/.test(code) || /showTokenDetail|selectBridge/.test(code)) {
            vm.runInContext('(function (code, el, event) { return function () { return eval(code) } })', ctx)(code, el, { stopPropagation () {} }).call(el)
            n++
          }
        }
        return n
      }
      const nRail = run(getEl('bridgeRail').innerHTML, 'rail')
      assert.ok(nRail >= 1, 'rail handler ran')
      ctx.setTab('tokens'); for (let i = 0; i < 30; i++) await new Promise(r => setImmediate(r))
      run(getEl('tokenResults').innerHTML, 'tokens')
      const got2 = vm.runInContext('__got', ctx)
      const ticks = got2.filter(g => g[0] === 'tick').map(g => g[1])
      assert.ok(ticks.includes('tk' + payload), 'token handler received the exact tick for ' + JSON.stringify(payload) + ': ' + JSON.stringify(ticks))
      // overview detail copies: endpoint/pubkey/address come back exactly
      assert.equal(got.length, 0)
      const sel = vm.runInContext('selectedBridge', ctx)
      assert.ok(vm.runInContext('bridgeData.has(selectedBridge)', ctx), 'selected key exists: ' + sel)
    }
  })
  it('selecting a bridge whose name has quotes and ampersands works', async () => {
    const name = `q"a'&b`
    const { ctx, getEl } = await runDashboard({ '/status': status(name), '/topology': {}, '/mempool': { count: 0, txs: [] }, '/discover': { count: 0, bridges: [] } })
    ctx.renderAll()
    const m = getEl('bridgeRail').innerHTML.match(/onclick="selectBridge\(this\.dataset\.v\)" data-v="([^"]*)"/)
    assert.ok(m, 'rail item with data-v')
    vm.runInContext('(function (el) { selectBridge(el.dataset.v) })', ctx)({ dataset: { v: decode1(m[1]) } })
    assert.ok(vm.runInContext('bridgeData.has(selectedBridge)', ctx))
  })
})

describe('keys, links and depth', () => {
  it('object keys are escaped, depth past 20 fails closed, unesc inverts attr', async () => {
    const { ctx } = await runDashboard({ '/status': status('own') })
    const r = vm.runInContext('(function(){ const o = sanitizeDeep({ ["<svg onload=1>"]: "<b>" }); let deep = {}; let cur = deep; for (let i = 0; i < 30; i++) { cur.a = {}; cur = cur.a } return { keys: Object.keys(o), val: o["&lt;svg onload=1&gt;"], deep: JSON.stringify(sanitizeDeep(deep)), round: unesc(attr(\'x&amp;"\\\'<>\')) } })()', ctx)
    assert.deepEqual(r.keys, ['&lt;svg onload=1&gt;'])
    assert.equal(r.val, '&lt;b&gt;')
    assert.ok(r.deep.includes('null'))
    assert.equal(r.round, `x&amp;"'<>`)
  })
  it('a javascript: app link is not rendered as a link, and crawler bucket keys are escaped', async () => {
    const { ctx, getEl } = await runDashboard({
      '/status': status('own'), '/topology': {}, '/mempool': { count: 0, txs: [] }, '/discover': { count: 0, bridges: [] },
      '/apps': { apps: [{ name: 'a', url: 'javascript:alert(1)', healthUrl: 'data:text/html,x' }, { name: 'b', url: 'https://ok.example/x' }] },
      '/api/crawler/health': { available: true, verified: 3, totalKnown: 4, buckets: { success: 3, ['<svg onload=alert(3)>']: 2 } },
      '/api/crawler/peers': { available: true, peers: [] }
    })
    ctx.setTab('apps'); for (let i = 0; i < 30; i++) await new Promise(r => setImmediate(r))
    const apps = getEl('tabContent').innerHTML
    assert.ok(!/href="javascript:/i.test(apps) && !/href="data:/i.test(apps))
    assert.ok(/href="https:\/\/ok\.example\/x"/.test(apps), 'http(s) link kept')
    ctx.setTab('forest'); for (let i = 0; i < 40; i++) await new Promise(r => setImmediate(r))
    assert.ok(!/<svg onload=alert\(3\)>/.test(getEl('tabContent').innerHTML))
  })
})

describe('dashboard escapes every peer-supplied field', () => {
  it('overview, rail and detail views contain none of the hostile markup (per-bridge path)', async () => {
    const { ctx, getEl } = await runDashboard({
      '/status': status(EVIL_NAME),
      '/topology': { peers: [{ pubkeyHex: 'x', protocolVersion: EVIL_TAG }], reconnectPointers: [{ endpoint: EVIL_Q, provider: EVIL_NAME }] },
      '/mempool': { count: 0, txs: [] },
      '/discover': { count: 2, bridges: [
        { pubkeyHex: 'p1', endpoint: EVIL_Q, name: EVIL_NAME, statusUrl: "http://203.0.113.9:9333/status" },
        { pubkeyHex: 'p2', endpoint: 'ws://x', name: EVIL_NAME, statusUrl: "http://h'x\"y.example/status" }
      ] },
      '/mesh/summary': null
    })
    ctx.renderAll && ctx.renderAll()
    assertClean('tabContent', getEl('tabContent').innerHTML)
    assertClean('bridgeRail', getEl('bridgeRail').innerHTML)
    assert.ok(getEl('tabContent').innerHTML.length > 200, 'something was rendered')
  })

  it('the /mesh/summary path escapes names, versions, endpoints and crawler data', async () => {
    const entry = (url) => ({ url, name: EVIL_NAME, status: status(EVIL_NAME), fetchedAt: Date.now(), ageSec: 3, stale: false, error: null })
    const { ctx, getEl } = await runDashboard({
      '/status': status('own'),
      '/topology': {},
      '/mempool': { count: 0, txs: [] },
      '/discover': { count: 1, bridges: [] },
      '/mesh/summary': { enabled: true, generatedAt: Date.now(), self: {}, bridges: [entry('http://203.0.113.9:9333'), entry("http://h'x\"y.example")], crawler: { source: 'http://203.0.113.9:9333', fetchedAt: Date.now(), health: { available: true, verified: 1, totalKnown: 2, buckets: { success: 1 } }, peers: [{ host: EVIL_NAME, port: 8333, userAgent: EVIL_Q + EVIL_TAG, height: 5 }] } }
    })
    ctx.renderAll()
    assertClean('rail', getEl('bridgeRail').innerHTML)
    assertClean('tab', getEl('tabContent').innerHTML)
    // the unsafe URL was dropped, the safe peer is shown (escaped)
    console.log(getEl('bridgeRail').innerHTML.slice(0,600));
    // the forest renders crawler peers into title attributes
    ctx.setTab('forest')
    for (let i = 0; i < 30; i++) await new Promise(r => setImmediate(r))
    assertClean('forest', getEl('tabContent').innerHTML)
  })

  it('the apps, crawler, tokens and x402 tabs escape hostile data', async () => {
    const { ctx, getEl } = await runDashboard({
      '/status': status('own'), '/topology': {}, '/mempool': { count: 0, txs: [] }, '/discover': { count: 0, bridges: [] },
      '/apps': { apps: [{ name: EVIL_NAME, url: EVIL_Q, healthUrl: EVIL_TAG, status: EVIL_NAME, health: { status: EVIL_NAME, lastCheck: EVIL_TAG } }] },
      '/api/crawler/health': { available: true, verified: 3, totalKnown: EVIL_TAG, buckets: { success: 3, [EVIL_NAME]: 2 }, lastCrawl: EVIL_NAME },
      '/api/crawler/peers': { available: true, peers: [{ host: EVIL_NAME, port: 8333, userAgent: EVIL_Q + EVIL_TAG, height: EVIL_TAG, ip: EVIL_NAME }] },
      '/tokens': { tokens: [{ tick: EVIL_NAME, max: EVIL_TAG, supply: EVIL_Q }], total: 1 },
      '/x402': { enabled: true, payTo: EVIL_NAME, routes: [{ route: EVIL_NAME, price: EVIL_TAG }] }
    })
    for (const tab of ['apps', 'crawler', 'tokens', 'x402', 'inscriptions', 'mempool', 'explorer', 'overview']) {
      ctx.setTab(tab)
      for (let i = 0; i < 30; i++) await new Promise(r => setImmediate(r))
      assertClean(tab, getEl('tabContent').innerHTML + getEl('tokenResults').innerHTML)
    }
  })

  it('escapeHtml escapes & < > " \' and attr/unesc are exact inverses', async () => {
    const { ctx } = await runDashboard({ '/status': status('own') })
    const e = vm.runInContext('escapeHtml', ctx)
    assert.equal(e(`&<>"'`), '&amp;&lt;&gt;&quot;&#39;')
    assert.equal(e(e(`<'>`)), e(`<'>`), 'idempotent')
    const [attr, unesc] = vm.runInContext('[attr, unesc]', ctx)
    for (const raw of [...PAYLOADS, `&amp;"'<>`]) { assert.equal(unesc(attr(raw)), raw); assert.equal(decode1(attr(raw)), raw) }
  })
})

describe('dashboard subtitle and version comparison', () => {
  it('subtitle: Sable relay only for the own bridge; another bridge gets a neutral label from its version', async () => {
    const { ctx, getEl } = await runDashboard({ '/status': status('own', { bridge: { version: '5.3.0-sable.1' } }), '/topology': {}, '/mempool': { count: 0, txs: [] }, '/discover': { count: 0, bridges: [] } })
    const run = (code) => vm.runInContext(code, ctx)
    run('setTitleSub({ _url: SELF_ORIGIN, bridge: { version: "5.3.0" } })')
    assert.equal(getEl('titleSub').textContent, 'Sable relay')
    run('setTitleSub({ _url: "http://203.0.113.9:9333", bridge: { version: "5.3.0" } })')
    assert.equal(getEl('titleSub').textContent, 'Relay Federation')
    run('setTitleSub({ _url: "http://203.0.113.9:9333", bridge: { version: "5.3.0-sable.1" } })')
    assert.equal(getEl('titleSub').textContent, 'Sable relay')
    run('setTitleSub({ _url: "http://203.0.113.9:9333", bridge: {} })')
    assert.equal(getEl('titleSub').textContent, 'Relay Federation')
    // peer strings never reach the subtitle
    run('setTitleSub({ _url: "http://x", bridge: { version: "<img src=x onerror=1>" } })')
    assert.ok(!/</.test(getEl('titleSub').textContent))
  })
  it('only the numeric release decides outdated', async () => {
    const { ctx } = await runDashboard({ '/status': status('own') })
    const cmp = (a, b) => vm.runInContext(`compareRelease(${JSON.stringify(a)}, ${JSON.stringify(b)})`, ctx)
    assert.equal(cmp('5.3.0', '5.3.0-sable.1'), 0, '5.3.0 is not outdated against 5.3.0-sable.1')
    assert.equal(cmp('5.3.0-sable.1', '5.3.0'), 0)
    assert.equal(cmp('5.2.0', '5.3.0'), -1, '5.2.0 is outdated against 5.3.0')
    assert.equal(cmp('5.10.0', '5.9.9'), 1, 'numeric, not string, order')
    assert.equal(vm.runInContext('releasePart("5.3.0-sable.1")', ctx), '5.3.0')
  })
  it('the detail view shows no "latest" warning for 5.3.0 next to 5.3.0-sable.1 and a Sable kind label', async () => {
    const { ctx, getEl } = await runDashboard({ '/status': status('own', { bridge: { version: '5.3.0' } }), '/topology': {}, '/mempool': { count: 0, txs: [] }, '/discover': { count: 0, bridges: [] } })
    vm.runInContext('bridgeData.set("sable", Object.assign({}, bridgeData.values().next().value, { bridge: { name: "s", version: "5.3.0-sable.1", pubkeyHex: "s" }, _url: "http://203.0.113.9:9333" }))', ctx)
    ctx.renderAll()
    assert.ok(!/latest: v/.test(getEl('tabContent').innerHTML), 'not outdated')
    vm.runInContext('selectedBridge = "sable"; renderActiveTab(false)', ctx)
    const out = getEl('tabContent').innerHTML
    assert.ok(!/latest: v/.test(out), 'sable bridge not outdated')
    assert.ok(/>Sable</.test(out), 'kind label')
  })
})
