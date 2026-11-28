// Preload for a child process: record every outbound socket connect, DNS lookup/resolve (callback and promise forms)
// and UDP socket to $NET_LOG (one JSON per line). With FAST_TIMERS=<n> every timer of 1 s or more is shortened n times,
// so the bridge's periodic jobs (peer refresh, discovery, cleanup, summaries) fire within seconds.
import net from 'node:net'
import dns from 'node:dns'
import dgram from 'node:dgram'
import { appendFileSync } from 'node:fs'
const log = (o) => { try { appendFileSync(process.env.NET_LOG, JSON.stringify(o) + '\n') } catch {} }
const origConnect = net.Socket.prototype.connect
net.Socket.prototype.connect = function (...args) {
  let a = args[0]
  if (Array.isArray(a)) a = a[0] // net.connect hands over the normalized [options, cb]
  if (a && typeof a === 'object') log({ kind: 'connect', host: a.host || a.path || 'localhost', port: a.port })
  else if (typeof a === 'number') log({ kind: 'connect', host: typeof args[1] === 'string' ? args[1] : 'localhost', port: a })
  else if (typeof a === 'string') log({ kind: 'connect', host: a, port: null })
  return origConnect.apply(this, args)
}
for (const mod of [dns, dns.promises]) {
  for (const fn of ['lookup', 'resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCname', 'resolveMx', 'resolveNs', 'resolveSrv', 'resolveTxt', 'reverse']) {
    const orig = mod[fn]
    if (typeof orig !== 'function') continue
    mod[fn] = function (host, ...rest) { log({ kind: 'dns', fn, host: String(host) }); return orig.call(this, host, ...rest) }
  }
}
const OrigResolver = dns.Resolver
dns.Resolver = class extends OrigResolver { constructor (...a) { super(...a); log({ kind: 'dns', fn: 'Resolver', host: '(new Resolver)' }) } }
const origDgram = dgram.createSocket
dgram.createSocket = function (...a) { log({ kind: 'udp' }); return origDgram.apply(this, a) }
const n = Number(process.env.FAST_TIMERS || 0)
if (n > 1) {
  const si = globalThis.setInterval
  const st = globalThis.setTimeout
  globalThis.setInterval = (f, ms, ...r) => si(f, ms >= 1000 ? Math.max(20, ms / n) : ms, ...r)
  globalThis.setTimeout = (f, ms, ...r) => st(f, ms >= 1000 && ms < 3600e3 ? Math.max(20, ms / n) : ms, ...r)
}
