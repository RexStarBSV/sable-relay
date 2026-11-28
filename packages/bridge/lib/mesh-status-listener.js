import http from 'node:http'

/**
 * Restricted mesh status listener.
 *
 * A request that reaches the bridge through Tor, a VPS front or any other tunnel comes from loopback
 * or from the tunnel address, so the full status server must not face it: it carries the dashboard,
 * operator routes behind one secret, /broadcast, x402 routes and /mesh/proxy. This listener answers
 * only three read-only routes and nothing else:
 *
 *   GET /status    the unauthenticated status view (the same as an anonymous call to the status server)
 *   GET /discover  the public list of known bridges
 *   GET /health    a small health summary
 *
 * and, mounted by the caller, the wallet-facing routes (see mount()). Every other path answers 404 and
 * every other method on a known path 405. It never reads the status secret, so no
 * request to it is ever operator-authenticated.
 *
 * Use it for the onion (config onion.exposeStatus) and for a VPS front's port 9333.
 */
export class MeshStatusListener {
  /**
   * @param {object} opts
   * @param {() => Promise<object>} opts.getStatus - returns the unauthenticated status object
   * @param {(ctx: { host: string|undefined, proto: string }) => Promise<object>|object} opts.getDiscover
   * @param {() => Promise<object>|object} opts.getHealth
   * @param {number} [opts.port=9334]
   * @param {string} [opts.bind='127.0.0.1']
   * @param {(...args: any[]) => void} [opts.errorLog] defaults to console.error
   */
  constructor (opts) {
    this._getStatus = opts.getStatus
    this._getDiscover = opts.getDiscover
    this._getHealth = opts.getHealth
    this._port = opts.port ?? 9334
    this._bind = opts.bind || '127.0.0.1'
    this._errorLog = typeof opts.errorLog === 'function' ? opts.errorLog : (...a) => console.error(...a)
    this._server = null
    /** @type {Map<string, Function>} "METHOD /path" -> handler */
    this._routes = new Map()
    this._paths = new Set()
    const json = (fn) => async (req, res) => {
      const body = JSON.stringify(await fn(req)) // compute first: a failure must still be able to answer 500
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' })
      res.end(body)
    }
    this.mount('GET', '/status', json(() => this._getStatus()))
    this.mount('GET', '/discover', json((req) => this._getDiscover({ host: req.headers.host, proto: 'http' })))
    this.mount('GET', '/health', json(() => this._getHealth()))
  }

  start () {
    return new Promise((resolve, reject) => {
      this._server = http.createServer((req, res) => {
        this._handle(req, res).catch((err) => {
          this._errorLog(`[mesh-status] ${req.method} ${String(req.url || '').split('?')[0]} failed: ${err && err.message ? err.message : err}`)
          if (!res.headersSent) { res.writeHead(500); res.end() }
        })
      })
      this._server.maxHeadersCount = 50
      this._server.maxConnections = 256
      this._server.headersTimeout = 10000
      this._server.requestTimeout = 15000
      this._server.keepAliveTimeout = 5000
      this._server.on('error', reject)
      this._server.listen(this._port, this._bind, () => resolve())
    })
  }

  /** @returns {{ address: string, port: number }|null} */
  address () {
    const a = this._server && this._server.address()
    return a && typeof a === 'object' ? { address: a.address, port: a.port } : null
  }

  stop () {
    return new Promise((resolve) => {
      if (!this._server) return resolve()
      this._server.close(() => resolve())
      this._server.closeAllConnections?.()
      this._server = null
    })
  }

  /**
   * Add a route. Used for the wallet-facing routes (broadcast, price, identity): the handler is the
   * status server's own handler running in anonymous mode (never operator-authenticated, the x402
   * gate applies). This is the mount hook for further wallet routes, for example the ARC-shaped
   * POST /v1/tx once it exists.
   * @param {string} method
   * @param {string} path exact path
   * @param {(req, res) => Promise<void>|void} handler
   */
  mount (method, path, handler) {
    this._routes.set(`${method.toUpperCase()} ${path}`, handler)
    this._paths.add(path)
  }

  async _handle (req, res) {
    let path
    try { path = new URL(req.url, 'http://x').pathname } catch { res.writeHead(400); res.end(); return }
    const handler = this._routes.get(`${req.method} ${path}`)
    if (handler) return handler(req, res)
    if (this._paths.has(path)) {
      res.writeHead(405, { Allow: [...this._routes.keys()].filter(k => k.endsWith(' ' + path)).map(k => k.split(' ')[0]).join(', ') })
      res.end()
      return
    }
    res.writeHead(404, { 'Content-Type': 'application/json' })
    res.end(JSON.stringify({ error: 'not found' }))
  }
}
