import { PrivateKey, ProtoWallet, KeyDeriver } from '@bsv/sdk'

/**
 * The bridge's identity for BRC-104 authentication and for BRC-29 payment keys: the bridge key
 * that is already in memory (config.wif). One ProtoWallet and one KeyDeriver per key, built once.
 * The key is never logged and never returned by any route; only the public key leaves here.
 */

export const BRC29_PROTOCOL = [2, '3241645161d8']

const cache = new Map()

/**
 * @param {{ wif?: string }} config
 * @returns {{ wallet: ProtoWallet, keyDeriver: KeyDeriver, publicKeyHex: string }}
 */
export function getIdentity (config) {
  const wif = config && config.wif
  if (!wif || typeof wif !== 'string') throw new Error('bridge key (wif) is not available')
  let id = cache.get(wif)
  if (id) return id
  const key = PrivateKey.fromWif(wif)
  const keyDeriver = new KeyDeriver(key)
  const wallet = new ProtoWallet(keyDeriver)
  id = { wallet, keyDeriver, publicKeyHex: key.toPublicKey().toString() }
  if (cache.size > 8) cache.clear()
  cache.set(wif, id)
  return id
}

/** The public key only, or null when the config holds no usable key. */
export function identityKeyOf (config) {
  try { return getIdentity(config).publicKeyHex } catch { return null }
}
