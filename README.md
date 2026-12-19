<p align="center"><img src="assets/logo/sable-logo.svg" width="160" alt="Sable logo: a silver paw print with a soft gold glow, its pads joined like a mesh"></p>

# Sable

**Sable is a privacy-hardened, Tor-first, compatible fork of [Relay Federation](https://github.com/indelible-federation/relay-federation) by Indelible Federation.**

Relay Federation is a Node.js mesh of lightweight BSV SPV bridge nodes. Each bridge syncs block headers, verifies Merkle proofs, relays transactions to the BSV network, peers with other bridges over WebSocket using a cryptographic identity, and serves a REST API to applications, with no full node required. A wallet broadcasts to one bridge and the transaction propagates through the mesh to the whole network, and it reads SPV data back the same way.

Sable keeps all of that and adds a private-by-default operating mode. A bridge can run as a **Tor-only leaf** that never exposes its IP address, syncs headers and confirms transactions **entirely over Tor**, and verifies everything against its own validated header chain instead of trusting a provider. It is for operators who want a sovereign, self-sufficient bridge they can run from home without revealing where it is, and for wallets that want a broadcast-and-read path they control.

This fork is not affiliated with or endorsed by Indelible Federation. See [Licence and attribution](#licence-and-attribution).

## Who it's for

- **Home and mobile bridge operators** who want to take part in the federation from a laptop or phone, over Tor, without hosting anything or revealing where they are.
- **Privacy-focused operators** who want a sovereign bridge that confirms transactions against its own validated header chain and never takes a provider's word for it.
- **Wallet and application developers** who want a broadcast-and-read path they control, with a local REST API and no full node to run.

## Fully compatible with upstream

Sable is a drop-in participant in the same federation:

- **Same protocol, same mesh.** A Sable bridge peers normally with upstream bridges. There are no wire changes to the base protocol, and handshake version negotiation is unchanged.
- **No breaking additions.** The one protocol extension (peer exchange 1.1) is used only between two bridges that both advertise it. Paired with an upstream 1.0 bridge, it negotiates 1.0 and exchanges no new message types. The mesh-confirmation messages are likewise optional and ignored by a peer that does not speak them.
- **Config is additive.** Every configuration key Sable adds is optional. An existing upstream `config.json` runs unchanged, and a Sable bridge with no extra configuration behaves like upstream.
- **Tracks upstream.** Sable is kept rebased on current upstream so operators can follow along.

You can mix Sable and upstream bridges in one federation and they interoperate.

## What Sable adds over upstream

### Private by default: Tor-only leaf mode

- **All-Tor mode.** With `allTor: true`, every connection the bridge makes (mesh peers, header providers, broadcast) goes through Tor's SOCKS proxy. There are no direct connections and no inbound listener, so the node's real IP address is never exposed. A **fresh install defaults to this mode**, so a new bridge is private out of the box, and opting out is an explicit choice.
- **Leaf mode.** A leaf is an outbound-only bridge. The gossip listener is off, nothing binds to a public interface, and the bridge needs no reachable address. It still dials out, relays transactions, syncs headers and serves its local API. This is the right shape for a home or mobile operator who wants to take part in the mesh without hosting anything.
- **Onion and VPS endpoints.** A bridge that does want to be reachable can advertise its on-chain endpoint as a Tor v3 `.onion` service, or as a VPS front that forwards to it, so the address published to the registry is never the operator's home IP. Peers reach an onion endpoint over Tor.
- **Per-purpose Tor circuit isolation.** Different purposes use different Tor circuits (RFC 1929 SOCKS credentials), so activity for one purpose is not linked to another on the same circuit.

### Headers and confirmations over Tor

When BSV P2P is off, as it is in all-Tor mode, headers come from the mesh and from an HTTP provider reached over Tor. Some popular public providers sit behind a CDN that blocks the Tor network wholesale, which would leave a Tor-only node without a provider voice. Sable solves this:

- **Tor-reachable providers.** Sable can use providers that answer over Tor (for example GorillaPool JungleBus) for both header sync and transaction confirmation. The default provider for upstream (clearnet) mode is unchanged.
- **Fresh-circuit retry and provider rotation.** A provider request that fails, for instance a CDN challenge on one Tor exit, is retried on a fresh Tor circuit, and the bridge rotates across the providers configured. This is automatic, so a blocked exit routes around itself. The circuit that last worked is kept, so a healthy provider still costs one request.
- **Selectable DNS seeds.** The four standard BSV DNS seeds are selectable from the dashboard, with a primary of the operator's choice, used for node discovery when BSV P2P is on.

### Trustless transaction confirmation

A bridge confirms that a transaction is in a block by **verifying a Merkle proof against its own validated header chain**, never by trusting a provider's or a peer's word.

- The proof can come from an HTTP provider or be relayed by a mesh peer. Either way, the bridge recomputes the Merkle root from the proof and the transaction id and compares it to the Merkle root of a header it validated itself (proof of work, link and difficulty). A confirmation is recorded as verified only when they match.
- Because the trust anchor is the bridge's own validated root, a lying provider or peer cannot forge an inclusion. It would have to find a second pre-image of a block's Merkle root.
- Bridges serve the proofs they hold to each other (authenticated peers only, rate-limited), so a leaf with no HTTP provider can still obtain and independently verify a confirmation from the mesh.

### Mesh authentication hardening

- Mesh messages are processed only from a connection that completed an accepted handshake, so nothing a bridge does acts on an unauthenticated peer's traffic.
- Header-voice trust is cryptographic-handshake-only, and is kept separate from the message gate, so a legacy (non-crypto) peer can relay but never counts as a trusted header voice.
- A pinned key cannot be remapped to a new endpoint by an unsigned, relayed peer list. Endpoint changes come only from a signed announce, and re-keying a connection is restricted to configured seeds.
- Header requests and announces are integer-bounds-checked, so a malformed height cannot drive a serve loop.

### Bounded, binary transaction store

- Relayed and watched transaction bodies are stored as **binary**, which roughly halves the on-disk footprint compared with hex text. Moving an existing store to the binary format is a verified, resumable migration that never deletes the old copy until every body has been read back and checked.
- A prune bounds the body store's growth. It never evicts a transaction that is being watched or that backs a stored unspent output. It only trims disposable, aged bodies, and it backs off a persistently unreachable provider instead of hammering it.

### Wallet-facing API endpoints

Upstream gives apps a REST API but no way to ask a bridge whether an output is spent, to get a Merkle proof for an arbitrary transaction, or to be told about new blocks without polling. Sable adds those so a wallet can broadcast and read through one bridge:

- `GET /spent/:txid/:vout`: outpoint spend check, `{ spent, spendingTxid, source }`. The local cache is a hint, cross-checked against consensus data. A stale entry is cleared when consensus says the output is unspent, and if consensus data is unavailable, a local hit is returned labelled `local-unverified` rather than guessed.
- `GET /utxos/:address`: unspent outputs for an address from the local store (watched addresses), with a public-indexer fallback. Locally-cached spends that consensus contradicts are cleared.
- `GET /tx/:txid/hex`: raw transaction hex, same source order as `/tx/:txid` (mempool, then P2P, then an external indexer), for tools that need raw bytes.
- `GET /spv/:txid`: a Merkle proof with the block hash and Merkle root, so a client can verify inclusion against block headers without trusting a third party. Served from the local store when available, otherwise computed on demand in the same verifiable shape.
- `GET /fee-rate`: the broadcast rate plus the live minimum mining fee observed from Teranode status (`minerFloor`).
- `GET /block/:height`: block hash at a height from the local header store.
- `GET /blocks`: a Server-Sent Events stream of new blocks, from the P2P header client and Teranode announcements (the `source` field says which).
- `GET /rejected-txs`: a Server-Sent Events stream of transactions rejected by miners, from Teranode gossip, so a broadcaster learns of a rejection in about a second. Requires the status secret or a valid payment receipt.
- Spend marking on `/broadcast` happens only after a miner accepts the transaction, so a rejected or malformed post never marks its inputs spent.
- `GET /status` gains `chain`, `bridge.beacon` (registration and broadcast state), `dnsSeeds`, the Tor, leaf and all-Tor flags, and Teranode summary fields. `GET /topology` returns the mesh view and ranked reconnect pointers.

### Teranode connectivity

- A direct libp2p connection with no pre-shared key, which restores the Teranode gossip feed (blocks, subtrees, node status, rejections) that the published listener's PSK otherwise breaks.
- Kademlia DHT discovery in client mode, so the bridge finds further Teranode peers without a public address. Private-address (RFC 1918 and loopback) entries are dropped from the routing table.
- Static peers by IP multiaddress (configurable via `teranode.staticPeers` or `TERANODE_STATIC_PEERS`), DHT entry points (`teranode.dhtBootstrap` or `TERANODE_DHT_BOOTSTRAP`), a minimum-peer floor that triggers re-bootstrap, and unreachable entry peers re-dialled every 60 seconds.
- `npm run check-teranode` and `npm run check-deps` flag drift in the pinned Teranode release and in wire-affecting dependencies.

### Mesh discovery and resilience

- Beacon self-scan: the bridge reads the on-chain registry from its own store and node first, using an external indexer only as a backup.
- Low-peer re-discovery on every disconnect and on a 60-second watchdog when peers fall below `minPeers`.
- Peer exchange 1.1 (opt-in, both sides) with reconnect pointers, best-first dialling, and per-peer rate limits.
- ASN and provider diversity: no single hosting provider may hold more than a set share of peers (default 60%), applied once the mesh has at least 8 peers.
- Persistent peers kept across restarts, and faster startup via a background beacon backfill and single-flight handshakes.
- An unregistered bridge is rejected at the handshake with a wire-compatible error explaining how to register.

### Hardening

- Authenticated routes: `/mesh/proxy` to private or loopback targets, `/broadcast`, `/logs`, `/jobs/:id`, `/rejected-txs`, `/scan-address` and `/rebuild-inscription-index` require the status secret (or, for broadcast and rejections, a valid payment receipt). Request bodies are capped at 1 MB, standard security headers are sent, `/discover` withholds the operator-chosen name from unauthenticated callers, and the sample systemd unit is sandboxed.
- The WebSocket server caps unauthenticated connections per IP (10) and globally (300).
- Gossip and discovery flood protection: the bridge only probes or dials keys already trusted (on-chain registered or configured), so a peer cannot make it contact a victim. Inbound lists and the directory are capped with oldest-first eviction, and announces and dials are rate-limited and token-bucketed.
- Peer-supplied endpoints that are loopback, private or non-WebSocket are rejected where discovered peers enter.
- `ws` updated to 8.21, which fixes a fragmented-message memory-exhaustion denial of service.

### Reachability manifests

A bridge can publish a signed reachability manifest on-chain and serve what it has published at `GET /reachability`, so a client that has lost a service's usual address can find where it is reachable now. The bridge is an untrusted transport. Readers verify each token against a key they have pinned, so a bridge can withhold a manifest but cannot forge one.

### Memory bounds

The mempool is bounded by bytes (`mempoolMaxBytes`, default 256 MiB) as well as by count. Bodies are held as Buffers off the V8 heap, oldest evicted first, and a transaction larger than the whole budget is relayed but not held. Idle rate-limit entries are pruned.

## The localhost dashboard

Each bridge serves a dashboard on its local status port. It shows the live mesh topology (bridges, connected and wild peers, sampled Teranode miners, unreachables), node capabilities, storage and memory metrics, logs, an x402 payment panel, and a Settings panel (the all-Tor toggle with a hard confirm, DNS-seed selection, and network-mode switches that show live-versus-pending state).

The mesh map is static SVG drawn once per poll rather than a WebGL scene with a continuous draw loop, so it does not keep the GPU and CPU busy or load scripts from a third-party CDN. The layout is **responsive** and is built to read well on a **4K monitor, a laptop, and a phone-width** localhost view.

<p align="center"><img src="assets/overview.png" alt="Sable dashboard: overview with stats, settings, capabilities, and network panels" width="840"></p>

<p align="center"><img src="assets/mesh-topology.png" alt="Sable dashboard: expanded mesh topology with bridges, sampled Teranode miners, and unreachable nodes" width="840"></p>

<p align="center"><img src="assets/forest.png" alt="Sable localhost dashboard: the federation forest view" width="840"></p>

## Platform support

Sable runs on **Linux** today, with a sudo-free `systemd --user` service, or it can be run in the foreground. The core is portable Node.js with no custom native addons, and **Windows and macOS support is planned**. The remaining work there is per-OS service installation and packaging, not the relay itself. Tor runs on all three platforms, so the Tor-first features carry over.

## Running it

Install and start the same way as upstream:

```bash
npm install
relay-bridge init        # generate the bridge's identity and config
relay-bridge register    # register the bridge on-chain (optional for a leaf)
relay-bridge start
```

A fresh config defaults to an all-Tor leaf, so you will need Tor running locally (the bridge dials its SOCKS proxy, `127.0.0.1:9050` by default). For a wallet on the same machine, `relay-bridge start --personal` (or `"personal": true`) runs an outbound-only bridge whose status server binds to localhost. The wallet then uses the endpoints above on `http://127.0.0.1:9333`.

Requires Node.js 20 or newer.

## Configuration

Every key Sable adds is optional. Highlights (see the operator handbook for the full list):

| Key | Default | Meaning |
|---|---|---|
| `allTor` | `true` on a fresh install | Route everything over Tor. No direct connections, IP never exposed. |
| `leafMode` | `true` on a fresh install | Outbound-only. No gossip listener, no public bind. |
| `tor.socks` | `127.0.0.1:9050` | Tor SOCKS proxy the bridge dials. |
| `tor.dial` | `all` | Which traffic goes over Tor. |
| `dnsSeeds` | the four known seeds | Enabled BSV DNS seeds for node discovery (dashboard-selectable). |
| `mempoolMaxBytes` | `268435456` (256 MiB) | Maximum total raw bytes held in the local mempool. |
| `minPeers` | `3` | Active bridge peers below which the bridge re-discovers immediately. |
| `teranode.staticPeers` / `teranode.dhtBootstrap` | none | Extra Teranode peers and DHT bootstrap multiaddresses. |

Existing upstream keys (`statusSecret`, `personal`, `host`, `fetchGlobalTxs`, and the rest) keep their meaning. Set `statusSecret` on any bridge reachable from outside its machine, since several routes authenticate with it.

## Testing

```bash
npm install
npm test
```

`npm test` runs `node --test` across the packages. `npm run check-all` compares the fork against upstream and the pinned Teranode and dependency versions.

## Contributing

Issues and pull requests are welcome. Bug reports, compatibility notes, and platform-support contributions are especially appreciated. Please keep changes wire-compatible with upstream unless they are strictly opt-in.

Security issues are different: please do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md) for how to report one privately so it can be handled before disclosure.

## Licence and attribution

Licensed under the **Business Source License 1.1 (BSL-1.1)** by **Indelible Federation** (the Licensor), converting to MIT on the change date in the licence. The full text is in [LICENSE](LICENSE). This is **source-available**, not open source.

The Additional Use Grant allows personal, non-commercial, educational and evaluation use. It does **not** allow using the work to offer a competing commercial relay, federation or mesh-networking service without the Licensor's written permission. Read the licence itself for the exact terms. Anything outside the grant needs written permission from the Licensor.

This fork is not affiliated with or endorsed by Indelible Federation, and no permission from the Licensor is claimed or implied. The original Relay Federation was written by Indelible Federation and its contributors, and the credit for the design and the base code is theirs. Sable keeps the original licence and notices.

Sable modifications are copyright their author, and "Sable" is a project name and mark of the maintainer, separate from the code licence above. Maintainer: RexStarBSV. Contributions, questions, and security reports all go through this repository: see [Contributing](#contributing) and [SECURITY.md](SECURITY.md).
