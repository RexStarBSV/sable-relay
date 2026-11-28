import { PassThrough } from 'node:stream'

/**
 * Drive a StatusServer's request handler with mock request and response objects.
 * No socket is opened.
 */
export async function inproc (server, { method = 'GET', url = '/', headers = {}, body = null, remoteAddress = '127.0.0.1' } = {}) {
  const req = new PassThrough()
  req.method = method
  req.url = url
  req.headers = Object.fromEntries(Object.entries({ host: 'bridge.test', ...headers }).map(([k, v]) => [k.toLowerCase(), v]))
  req.socket = { remoteAddress, encrypted: false }
  const chunks = []
  let finish
  const done = new Promise(resolve => { finish = resolve })
  const res = {
    headersSent: false,
    statusCode: 200,
    _headers: {},
    setHeader (k, v) { this._headers[k.toLowerCase()] = v },
    writeHead (status, hdrs = {}) {
      this.statusCode = status
      for (const [k, v] of Object.entries(hdrs)) this._headers[k.toLowerCase()] = v
      this.headersSent = true
    },
    write (c) { chunks.push(Buffer.from(c)); return true },
    end (c) { if (c) chunks.push(Buffer.from(c)); this.headersSent = true; finish() },
    on () {}
  }
  if (body !== null && body !== undefined) req.write(Buffer.isBuffer(body) ? body : Buffer.from(String(body)))
  req.end()
  const handled = server._handleRequest(req, res).catch(err => {
    if (!res.headersSent) { res.writeHead(err.status || 500); res.end('error') }
  })
  await Promise.race([done, handled])
  await handled
  const buf = Buffer.concat(chunks)
  return { status: res.statusCode, headers: res._headers, buf, text: buf.toString('utf8'), json () { return JSON.parse(buf.toString('utf8')) } }
}

/** An @bsv/sdk HttpClient (request(url, options)) that calls the in-process handler. */
export function sdkHttpClient (server) {
  return {
    async request (url, options = {}) {
      const u = new URL(url)
      let body = null
      if (options.data !== undefined && options.data !== null) {
        body = typeof options.data === 'string' ? options.data : JSON.stringify(options.data)
      }
      const r = await inproc(server, { method: options.method || 'GET', url: u.pathname + u.search, headers: options.headers || {}, body })
      let data
      try { data = JSON.parse(r.text) } catch { data = r.text }
      return { ok: r.status >= 200 && r.status <= 299, status: r.status, statusText: String(r.status), data }
    }
  }
}
