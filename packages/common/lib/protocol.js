/**
 * Protocol constants for the Federated SPV Relay Mesh.
 *
 * These define the on-chain registry wire format, beacon address,
 * supported capabilities, and protocol versions.
 */

/** OP_RETURN protocol prefix for registry transactions */
export const PROTOCOL_PREFIX = 'indelible.bridge-registry'

/**
 * Deterministic beacon address derived from SHA-256(PROTOCOL_PREFIX).
 * All registration/deregistration txs send BEACON_SATOSHIS dust here
 * so the chain scanner can find them via address history.
 *
 * Derivation: SHA-256('indelible.bridge-registry') → first 20 bytes → P2PKH address
 */
export const BEACON_ADDRESS = '1KhH4VshyN8PnzxbTSjiojcQbbABNSZyzR'

/** Dust amount sent to beacon address for tx discoverability */
export const BEACON_SATOSHIS = 100

/** Valid bridge capabilities advertised in registration */
export const VALID_CAPABILITIES = ['tx_relay', 'header_sync', 'broadcast', 'address_history']

/**
 * Supported protocol versions for handshake negotiation.
 * The handshake selects the highest MUTUAL version, so this is backward-compatible:
 * a v1.1 node and a canonical v1.0 node negotiate down to '1.0' and never exchange
 * v1.1-only messages (PEX). Two v1.1 nodes negotiate '1.1' and enable peer exchange.
 */
export const SUPPORTED_VERSIONS = ['1.0', '1.1']

/** Peer-exchange (PEX) gossip is available from this protocol version onward. */
export const PEX_MIN_VERSION = '1.1'

/** Minimum stake bond in satoshis — proof of BSV ownership. Operators can stake more for higher trust. */
export const MIN_STAKE_SATS = 1_000_000

/** Handshake timeout — drop connection if not completed within this window */
export const HANDSHAKE_TIMEOUT_MS = 10000
