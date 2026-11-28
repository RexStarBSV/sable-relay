import dns from 'node:dns/promises'
import { isPublicMultiaddr } from './teranode-peerstore.js'

/**
 * Runtime /dnsaddr resolution for Teranode bootstrap peers.
 *
 * /dnsaddr/<domain> is a libp2p name: the TXT records of _dnsaddr.<domain> (some publishers use the
 * bare name, so that is tried when the first has no records) each hold
 *   dnsaddr=/dns4/<host>/tcp/<port>/p2p/<peer id>
 * Peers are dialed by host name, so an address that moves is followed; the peer id in the record is
 * verified by libp2p when connecting, so a wrong id fails loudly instead of connecting to the wrong node.
 */

export const DEFAULT_MAINNET_DNSADDR = 'mainnet.bootstrap.teranode.bsvb.tech'
export const DNSADDR_REFRESH_MS = 30 * 60 * 1000
/** At most this many addresses are taken from one name: a hostile TXT answer cannot make us dial hundreds. */
export const MAX_DNSADDR_RECORDS = 16
const PEER_ID_RE = /^[A-Za-z0-9]{40,64}$/

/**
 * Parse TXT records (as returned by dns.resolveTxt: arrays of string chunks) into dialable addresses.
 * Records that are not dnsaddr= records, or are malformed, are skipped.
 * @param {string[][]|string[]} records
 * @returns {Array<{ addr: string, host: string, port: number, peerId: string }>}
 */
export function parseDnsaddrTxt (records) {
  const out = []
  const seen = new Set()
  for (const rec of records || []) {
    const text = (Array.isArray(rec) ? rec.join('') : String(rec)).trim()
    if (!text.startsWith('dnsaddr=')) continue
    const addr = text.slice('dnsaddr='.length).trim()
    const parts = addr.split('/').filter(Boolean)
    // dns4|dns6|dns|ip4|ip6 / host / tcp / port / p2p / id
    if (parts.length !== 6) continue
    const [proto, host, tcp, portStr, p2p, peerId] = parts
    if (!['dns', 'dns4', 'dns6', 'ip4', 'ip6'].includes(proto) || tcp !== 'tcp' || p2p !== 'p2p') continue
    const port = Number(portStr)
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || !PEER_ID_RE.test(peerId)) continue
    if (seen.has(addr)) continue
    // A TXT record is untrusted input: loopback, private and reserved targets are never dialed.
    if (!isPublicMultiaddr(addr)) continue
    if (out.length >= MAX_DNSADDR_RECORDS) break
    seen.add(addr)
    out.push({ addr, host, port, peerId })
  }
  return out
}

/** "/dnsaddr/x.example" or "x.example" -> "x.example" */
export function normalizeDnsaddrDomain (s) {
  return String(s).trim().replace(/^\/dnsaddr\//, '').replace(/\/+$/, '')
}

/**
 * Resolve one /dnsaddr domain.
 * @param {string} domain
 * @param {{ resolveTxt?: (name: string) => Promise<string[][]> }} [io] injectable for tests
 * @returns {Promise<Array<{ addr: string, host: string, port: number, peerId: string }>>}
 */
export async function resolveDnsaddr (domain, io = {}) {
  const resolveTxt = io.resolveTxt || ((n) => dns.resolveTxt(n))
  const d = normalizeDnsaddrDomain(domain)
  let records = []
  try { records = await resolveTxt(`_dnsaddr.${d}`) } catch { records = [] }
  let parsed = parseDnsaddrTxt(records)
  if (parsed.length === 0) {
    try { records = await resolveTxt(d) } catch (e) { if (records.length === 0) throw e }
    parsed = parseDnsaddrTxt(records)
  }
  return parsed
}

/**
 * Which /dnsaddr names the Teranode client resolves. /dnsaddr names are TXT records and Tor cannot resolve
 * TXT, so the lookup would go to the system resolver and show this machine to its DNS server. Under
 * tor.dial "all" it is therefore off unless teranode.dnsaddr names something explicitly.
 * @returns {string[]|string|false|undefined} undefined means the client's own default
 */
export function resolveDnsaddrSetting (config, dialPolicy, envList = []) {
  if (config.teranode && config.teranode.dnsaddr !== undefined) return config.teranode.dnsaddr
  if (dialPolicy && dialPolicy.mode === 'all' && dialPolicy.hasTor) return []
  return envList.length ? envList : undefined
}
