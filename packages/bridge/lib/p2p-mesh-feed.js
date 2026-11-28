/**
 * Feed transactions received from BSV P2P into the local relay (mempool, address watcher) and, when
 * relayToMesh is true, announce them to mesh peers as 'p2p-relay' chatter.
 *
 * An onion-only bridge keeps relayToMesh off by default: a BSV P2P peer that can see this machine's IP
 * could send a unique transaction on its own connection and watch the onion's mesh link for the matching
 * announce, which would tie the onion to the IP. config p2p.relayToMesh: true turns it back on.
 *
 * @param {import('node:events').EventEmitter} bsvNode emits 'tx' { txid, rawHex }
 * @param {import('./tx-relay.js').TxRelay} txRelay
 * @param {{ relayToMesh: boolean }} opts
 */
export function feedP2PTxs (bsvNode, txRelay, { relayToMesh }) {
  bsvNode.on('tx', ({ txid, rawHex }) => {
    if (!txRelay.seen.has(txid)) txRelay.broadcastTx(txid, rawHex, 'p2p-relay', { announce: relayToMesh !== false })
  })
}
