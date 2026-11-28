import { PassThrough } from 'node:stream'

/** Like inproc, but the request carries a verified identity key (as if BRC-104 had verified it). */
export async function inprocAs (server, identityKey, { method = 'GET', url = '/', headers = {}, body = null, remoteAddress = '127.0.0.1' } = {}) {
  const req = new PassThrough()
  req.method = method
  req.url = url
  req.headers = Object.fromEntries(Object.entries({ host: 'bridge.test', ...headers }).map(([k, v]) => [k.toLowerCase(), v]))
  req.socket = { remoteAddress, encrypted: false }
  req._identityKey = identityKey
  req._brc104Inner = true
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
