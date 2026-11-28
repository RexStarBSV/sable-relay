import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import tls from 'node:tls'
import { randomBytes } from 'node:crypto'

/**
 * Minimal SOCKS5 client for talking to Tor.
 *
 *  - The target is always sent as a domain name (address type 3), so Tor resolves it. The name
 *    never reaches the local DNS resolver. IP literals go the same way.
 *  - No fallback: if the proxy is down, refuses or times out, the connection fails.
 *  - Optional user and password (RFC 1929). Tor puts streams with different credentials on
 *    different circuits, so each purpose gets its own.
 *
 * Used as the `agent` option of `ws` and of http.request. No new dependency.
 */

const REPLY_TEXT = {
  1: 'general failure',
  2: 'connection not allowed by ruleset',
  3: 'network unreachable',
  4: 'host unreachable',
  5: 'connection refused',
  6: 'TTL expired',
  7: 'command not supported',
  8: 'address type not supported'
}

/**
 * Parse "host:port" (or {host, port}) into a SOCKS address.
 * @param {string|{host:string,port:number}} socks
 * @returns {{ host: string, port: number }}
 */
export function parseSocksAddress (socks) {
  if (socks && typeof socks === 'object') {
    const port = Number(socks.port)
    if (socks.host && Number.isInteger(port) && port > 0 && port < 65536) return { host: String(socks.host), port }
  } else if (typeof socks === 'string') {
    const m = /^(\[[^\]]+\]|[^:]+):(\d{1,5})$/.exec(socks.trim())
    if (m) {
      const port = Number(m[2])
      if (port > 0 && port < 65536) return { host: m[1].replace(/^\[|\]$/g, ''), port }
    }
  }
  throw new Error('tor.socks must be "host:port"')
}

/**
 * Open a SOCKS5 tunnel to host:port through the proxy and return the connected socket.
 * @param {{ host: string, port: number }} proxy
 * @param {string} host target name (sent as a domain name, never resolved here)
 * @param {number} port
 * @param {{ user?: string, pass?: string, timeoutMs?: number }} [opts]
 * @returns {Promise<net.Socket>}
 */
export function socksConnect (proxy, host, port, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? 60000
  const hostBuf = Buffer.from(String(host).replace(/^\[|\]$/g, ''))
  const useAuth = opts.user !== undefined
  return new Promise((resolve, reject) => {
    if (hostBuf.length === 0 || hostBuf.length > 255) return reject(new Error('socks: bad target name'))
    const sock = net.connect({ host: proxy.host, port: proxy.port })
    let stage = 'connect'
    let buf = Buffer.alloc(0)
    let done = false
    const fail = (err) => {
      if (done) return
      done = true
      clearTimeout(timer)
      sock.destroy()
      reject(err instanceof Error ? err : new Error(String(err)))
    }
    const timer = setTimeout(() => fail(new Error(`socks: timeout at ${stage}`)), timeoutMs)
    sock.on('error', fail)
    sock.on('close', () => fail(new Error(`socks: proxy closed the connection at ${stage}`)))

    sock.once('connect', () => {
      stage = 'greeting'
      sock.write(useAuth ? Buffer.from([5, 2, 0, 2]) : Buffer.from([5, 1, 0]))
    })

    const sendConnect = () => {
      stage = 'connect-reply'
      const req = Buffer.concat([Buffer.from([5, 1, 0, 3, hostBuf.length]), hostBuf, Buffer.from([(port >> 8) & 0xff, port & 0xff])])
      sock.write(req)
    }

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk])
      for (;;) {
        if (stage === 'greeting') {
          if (buf.length < 2) return
          if (buf[0] !== 5) return fail(new Error('socks: not a SOCKS5 proxy'))
          const method = buf[1]
          buf = buf.subarray(2)
          if (method === 0 && useAuth && opts.requireAuth) return fail(new Error('socks: proxy chose no authentication although isolation was requested'))
          if (method === 0) { sendConnect() } else if (method === 2 && useAuth) {
            const u = Buffer.from(opts.user)
            const p = Buffer.from(opts.pass ?? '')
            if (u.length > 255 || p.length > 255) return fail(new Error('socks: credentials too long'))
            stage = 'auth'
            sock.write(Buffer.concat([Buffer.from([1, u.length]), u, Buffer.from([p.length]), p]))
          } else return fail(new Error('socks: proxy offered no acceptable auth method'))
        } else if (stage === 'auth') {
          if (buf.length < 2) return
          if (buf[0] !== 1) return fail(new Error('socks: bad authentication reply'))
          if (buf[1] !== 0) return fail(new Error('socks: authentication refused'))
          buf = buf.subarray(2)
          sendConnect()
        } else if (stage === 'connect-reply') {
          if (buf.length < 5) return
          if (buf[0] !== 5) return fail(new Error('socks: bad reply'))
          if (buf[1] !== 0) return fail(new Error(`socks: ${REPLY_TEXT[buf[1]] || 'error ' + buf[1]}`))
          const atyp = buf[3]
          const addrLen = atyp === 1 ? 4 : atyp === 4 ? 16 : atyp === 3 ? 1 + buf[4] : -1
          if (addrLen < 0) return fail(new Error('socks: bad address type in reply'))
          const total = 4 + addrLen + 2
          if (buf.length < total) return
          const rest = buf.subarray(total)
          done = true
          clearTimeout(timer)
          sock.removeListener('data', onData)
          sock.removeListener('error', fail)
          sock.removeAllListeners('close')
          if (rest.length) sock.unshift(rest)
          return resolve(sock)
        } else return
      }
    }
    sock.on('data', onData)
  })
}

function makeAgentClass (Base, secure) {
  return class SocksAgent extends Base {
    constructor (opts) {
      super({ keepAlive: false })
      this._proxy = opts.proxy
      this._creds = opts.user !== undefined ? { user: opts.user, pass: opts.pass, requireAuth: true } : {}
      this._timeoutMs = opts.timeoutMs ?? 60000
    }

    createConnection (options, cb) {
      const host = options.hostname || options.host
      const port = Number(options.port) || (secure ? 443 : 80)
      // One Tor circuit per destination as well as per purpose: the credentials carry the target name.
      const creds = this._creds.user !== undefined ? { ...this._creds, user: `${this._creds.user}:${host}` } : this._creds
      socksConnect(this._proxy, host, port, { ...creds, timeoutMs: this._timeoutMs }).then((sock) => {
        if (!secure) return cb(null, sock)
        const t = tls.connect({ socket: sock, servername: host, ...(options.rejectUnauthorized === false ? { rejectUnauthorized: false } : {}) })
        t.once('secureConnect', () => cb(null, t))
        t.once('error', (e) => cb(e))
      }, (err) => cb(err))
    }
  }
}

const HttpSocksAgent = makeAgentClass(http.Agent, false)
const HttpsSocksAgent = makeAgentClass(https.Agent, true)

/**
 * A factory for agents that send every connection through Tor.
 *
 * @param {object} cfg
 * @param {string|{host:string,port:number}} cfg.socks Tor SOCKS5 address
 * @param {boolean} [cfg.isolate=true] separate credentials (so separate Tor circuits) per purpose
 * @param {number} [cfg.timeoutMs=60000]
 * @returns {{ proxy: object, agentFor: (endpoint: string, purpose?: string) => http.Agent, torHttpGet: Function }}
 */
export function createTorTransport (cfg) {
  const proxy = parseSocksAddress(cfg.socks)
  const isolate = cfg.isolate !== false
  const timeoutMs = cfg.timeoutMs ?? 60000
  const session = randomBytes(6).toString('hex')
  const cache = new Map()

  function agentFor (endpoint, purpose = 'mesh', circuit) {
    const secure = /^(wss|https):/i.test(endpoint)
    if (circuit !== undefined && circuit !== null && circuit !== '') {
      // One-off agent with its own credentials, so Tor puts this request on a distinct circuit. Not cached.
      const tag = String(circuit).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 64)
      const Cls = secure ? HttpsSocksAgent : HttpSocksAgent
      return new Cls({ proxy, timeoutMs, user: `relay-bridge-${purpose}-c-${tag}`, pass: session })
    }
    const key = `${secure ? 's' : 'p'}:${isolate ? purpose : ''}`
    let a = cache.get(key)
    if (!a) {
      const Cls = secure ? HttpsSocksAgent : HttpSocksAgent
      a = new Cls({ proxy, timeoutMs, ...(isolate ? { user: `relay-bridge-${purpose}`, pass: session } : {}) })
      cache.set(key, a)
    }
    return a
  }

  /**
   * Send an HTTP request through Tor. Node's built-in fetch cannot take an agent, so this uses
   * http(s).request. `timeoutMs` is a total deadline for the whole exchange (connect, send, receive),
   * not an idle timeout, so a peer that trickles bytes cannot hold the call open.
   * @param {string} url
   * @param {{ method?: string, headers?: object, body?: Buffer|string, timeoutMs?: number, maxBytes?: number, purpose?: string, circuit?: string, signal?: AbortSignal }} [o] circuit: optional tag; a distinct tag gets a distinct Tor circuit for this one request
   * @returns {Promise<{ ok: boolean, status: number, text: string, headers: object, json: () => any }>}
   */
  function torRequest (url, o = {}) {
    const maxBytes = o.maxBytes ?? 1024 * 1024
    const ms = o.timeoutMs ?? 20000
    return new Promise((resolve, reject) => {
      let u
      try { u = new URL(url) } catch (e) { return reject(e) }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return reject(new Error('torHttpGet: http or https only'))
      const lib = u.protocol === 'https:' ? https : http
      let settled = false
      let req = null
      const finish = (fn, v) => { if (settled) return; settled = true; clearTimeout(deadline); fn(v) }
      const abort = (e) => { finish(reject, e); if (req) req.destroy() }
      const deadline = setTimeout(() => abort(new Error('torHttpGet: timeout')), ms)
      if (o.signal) {
        if (o.signal.aborted) return abort(new Error('torHttpGet: aborted'))
        o.signal.addEventListener('abort', () => abort(new Error('torHttpGet: aborted')), { once: true })
      }
      req = lib.request(u, { agent: agentFor(url, o.purpose || 'http', o.circuit), method: o.method || 'GET', headers: { Accept: 'application/json', ...(o.headers || {}) } }, (res) => {
        const chunks = []
        let size = 0
        res.on('data', (c) => {
          size += c.length
          if (size > maxBytes) return abort(new Error('torHttpGet: response too large'))
          chunks.push(c)
        })
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          finish(resolve, { ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, text, headers: res.headers, json: () => JSON.parse(text) })
        })
        res.on('error', abort)
      })
      req.on('error', abort)
      if (o.body !== undefined && o.body !== null) req.write(o.body)
      req.end()
    })
  }

  function torHttpGet (url, o = {}) {
    return torRequest(url, { ...o, method: 'GET' })
  }

  /**
   * fetch()-shaped call through Tor, for code that expects a Response (ok, status, headers.get, json(), text()).
   * Handles method, headers, string/Buffer body and signal; nothing else.
   */
  async function torFetch (url, init = {}) {
    const headers = {}
    if (init.headers) {
      const entries = typeof init.headers.entries === 'function' ? [...init.headers.entries()] : Object.entries(init.headers)
      for (const [k, v] of entries) headers[k] = v
    }
    const body = init.body instanceof Uint8Array ? Buffer.from(init.body) : init.body
    const r = await torRequest(String(url), { method: init.method || 'GET', headers, body, timeoutMs: init.timeoutMs ?? 20000, maxBytes: init.maxBytes ?? 8 * 1024 * 1024, purpose: init.purpose || 'fetch', circuit: init.circuit, signal: init.signal })
    return {
      ok: r.ok,
      status: r.status,
      headers: { get: (k) => { const v = r.headers[String(k).toLowerCase()]; return Array.isArray(v) ? v.join(', ') : (v ?? null) } },
      text: async () => r.text,
      json: async () => JSON.parse(r.text)
    }
  }

  /** Whether the SOCKS port answers a TCP connect (used for status; never sends a name). */
  function checkReachable (ms = 2000) {
    return new Promise((resolve) => {
      const s = net.connect({ host: proxy.host, port: proxy.port })
      const t = setTimeout(() => { s.destroy(); resolve(false) }, ms)
      s.once('connect', () => { clearTimeout(t); s.destroy(); resolve(true) })
      s.once('error', () => { clearTimeout(t); resolve(false) })
    })
  }

  return { proxy, agentFor, torHttpGet, torRequest, torFetch, checkReachable }
}
