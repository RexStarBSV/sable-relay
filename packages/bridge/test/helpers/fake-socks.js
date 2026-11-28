import net from 'node:net'

/**
 * In-process fake SOCKS5 server for tests. `map` turns a requested name:port into a local
 * target { host, port }. Records every request so a test can assert the address type and name.
 * opts.replyCode makes it refuse; opts.stall makes it never answer; opts.requireAuth demands credentials.
 */
export async function startFakeSocks (map = {}, opts = {}) {
  const requests = []
  const server = net.createServer((client) => {
    let buf = Buffer.alloc(0)
    let stage = 'greeting'
    let creds = null
    client.on('error', () => {})
    client.on('data', (d) => {
      buf = Buffer.concat([buf, d])
      for (;;) {
        if (stage === 'greeting') {
          if (buf.length < 2 || buf.length < 2 + buf[1]) return
          const methods = [...buf.subarray(2, 2 + buf[1])]
          buf = buf.subarray(2 + buf[1])
          if (!opts.noAuthOnly && methods.includes(2)) { client.write(Buffer.from([5, 2])); stage = 'auth' } else if (opts.requireAuth && !opts.noAuthOnly) { client.write(Buffer.from([5, 0xff])); client.end(); return } else { client.write(Buffer.from([5, 0])); stage = 'request' }
        } else if (stage === 'auth') {
          if (buf.length < 2 || buf.length < 2 + buf[1] + 1) return
          const ulen = buf[1]
          const plen = buf[2 + ulen]
          if (buf.length < 3 + ulen + plen) return
          creds = { user: buf.subarray(2, 2 + ulen).toString(), pass: buf.subarray(3 + ulen, 3 + ulen + plen).toString() }
          buf = buf.subarray(3 + ulen + plen)
          client.write(Buffer.from([1, 0]))
          stage = 'request'
        } else if (stage === 'request') {
          if (buf.length < 5) return
          const atyp = buf[3]
          if (atyp !== 3) { requests.push({ atyp, name: null, creds }); client.write(Buffer.from([5, 8, 0, 1, 0, 0, 0, 0, 0, 0])); client.end(); return }
          const len = buf[4]
          if (buf.length < 5 + len + 2) return
          const name = buf.subarray(5, 5 + len).toString()
          const port = buf.readUInt16BE(5 + len)
          requests.push({ atyp, name, port, creds })
          buf = buf.subarray(5 + len + 2)
          if (opts.stall) return
          if (opts.replyCode) { client.write(Buffer.from([5, opts.replyCode, 0, 1, 0, 0, 0, 0, 0, 0])); client.end(); return }
          const target = map[`${name}:${port}`]
          if (!target) { client.write(Buffer.from([5, 4, 0, 1, 0, 0, 0, 0, 0, 0])); client.end(); return }
          const up = net.connect(target.port, target.host || '127.0.0.1')
          up.on('error', () => client.destroy())
          up.once('connect', () => {
            client.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]))
            if (buf.length) up.write(buf)
            client.pipe(up); up.pipe(client)
            stage = 'piping'
          })
          client.on('close', () => up.destroy())
          stage = 'waiting-upstream'
          return
        } else return
      }
    })
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return {
    port: server.address().port,
    address: `127.0.0.1:${server.address().port}`,
    requests,
    close: () => new Promise((resolve) => { server.close(resolve); server.closeAllConnections?.() })
  }
}
