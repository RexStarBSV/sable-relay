/**
 * Registry store
 *
 * Persists the set of trusted (registered) pubkeys + their last-known endpoints to
 * disk so a restart can trust peers and dial known nodes IMMEDIATELY, instead of
 * blocking the listener on a fresh on-chain beacon scan every boot. The scan still
 * runs — in the background — and refreshes this cache.
 *
 * Format (JSON): { savedAt, pubkeys: string[], peers: [{ pubkeyHex, endpoint, endpoints? }] }
 * (`endpoints`: optional further endpoints from the on-chain record or a verified announce)
 * Best-effort: a missing/corrupt file yields an empty registry, never throws.
 */
import { readFileSync, writeFileSync, renameSync } from 'node:fs'
import { sanitizeAlternates } from './endpoint-util.js'

function withAlts (peer, endpoints) {
  const alts = sanitizeAlternates(endpoints, peer.endpoint)
  return alts.length ? { ...peer, endpoints: alts } : peer
}

/**
 * Load the cached registry. Never throws — returns empty on any error.
 * @param {string} path
 * @returns {{ pubkeys: string[], peers: Array<{ pubkeyHex: string, endpoint: string }>, savedAt: number|null }}
 */
export function loadRegistry (path) {
  try {
    const j = JSON.parse(readFileSync(path, 'utf8'))
    return {
      pubkeys: Array.isArray(j.pubkeys) ? j.pubkeys.filter(p => typeof p === 'string') : [],
      peers: Array.isArray(j.peers)
        ? j.peers.filter(p => p && p.pubkeyHex && p.endpoint).map(p => withAlts({ pubkeyHex: p.pubkeyHex, endpoint: p.endpoint }, p.endpoints))
        : [],
      savedAt: typeof j.savedAt === 'number' ? j.savedAt : null
    }
  } catch {
    return { pubkeys: [], peers: [], savedAt: null }
  }
}

/**
 * Atomically persist the registry (write-temp + rename). Never throws.
 * @param {string} path
 * @param {Iterable<string>} pubkeys — registered pubkeys
 * @param {Array<{ pubkeyHex: string, endpoint: string }>} [peers] — peers with known endpoints
 * @returns {boolean} true on success
 */
export function saveRegistry (path, pubkeys, peers = []) {
  try {
    const data = {
      savedAt: Date.now(),
      pubkeys: [...new Set(pubkeys)],
      peers: (peers || [])
        .filter(p => p && p.pubkeyHex && p.endpoint)
        .map(p => withAlts({ pubkeyHex: p.pubkeyHex, endpoint: p.endpoint }, p.endpoints))
    }
    const tmp = path + '.tmp'
    writeFileSync(tmp, JSON.stringify(data))
    renameSync(tmp, path)
    return true
  } catch {
    return false
  }
}
