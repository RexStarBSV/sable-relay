# Changelog — @relay-federation/bridge

All notable changes to the federation bridge package. 5.3.0 is a security + reliability release — an SSRF guard on the dashboard proxy, bounded request bodies + broadcast rate-limiting, peer-mesh connection caps, a pinned and circuit-broken Teranode feed, an x402 payment-replay fix, and no hosted default endpoint.

## 5.3.0-sable.2 (2026-12-17)

**Unspent outputs are P2PKH only.** WhatsOnChain announced on 2026-12-14 that its address UTXO endpoints now also return bare pay-to-pubkey and bare multisig outputs, marked with a `scriptType` field. The bridge labelled every unspent output from WhatsOnChain as P2PKH, so an output of another kind would have been handed to a wallet with the wrong locking script, and the wallet's spend would be rejected. `GET /utxos/:address`, `GET /api/address/:addr/unspent` and the address balance now skip any entry marked `scriptType`, or whose script hash is not the address's P2PKH script, from WhatsOnChain and GorillaPool. No change for addresses that hold only P2PKH outputs.

## 5.3.0 — 2026-07-22

**Security + reliability hardening.** A batch of fixes that close request-handling and peer-mesh attack surface, make broadcasts and payments more robust, and stop the bridge from depending on any hosted default endpoint. Drop-in upgrade from 5.2.0 — your config and data are preserved. One behavior change to note (unhandled-error exit, below); everything else is transparent.

### Security

- **SSRF guard on the dashboard mesh proxy.** `GET /mesh/proxy` previously validated only the request *path* before fetching, so a crafted `url=` could reach cloud-metadata endpoints (169.254.169.254), loopback, or private-range hosts. It now resolves the target host and rejects private / loopback / link-local / CGNAT / multicast addresses (IPv4 and IPv6, including 6to4/Teredo tunnels), pins the connection to the validated IP so a DNS rebind can't swap in an internal address between check and fetch, refuses to follow redirects, and caps the upstream response size.
- **Request bodies are bounded.** The HTTP body reader was an unbounded accumulator — any POST could grow memory without limit. Control routes now cap at 256 KiB and broadcast routes at 24 MiB (enough for a full raw transaction), returning `413` past the limit. Also fixes a latent multi-byte-UTF-8 decode bug and a hung-request leak on a dropped connection.
- **Per-IP rate limiting on broadcast**, and a **pre-handshake connection cap** so a flood of unauthenticated sockets can't exhaust file descriptors before the handshake runs.
- **Inbound WebSocket frames are size-capped** (the `ws` default is 100 MiB) so a peer can't push an oversized frame.
- **Operator dashboard no longer loads code from a third-party CDN.** Three.js and its controls are now vendored into the package and served locally, and the dashboard sends a Content-Security-Policy — so no external host can inject executable code into the origin that holds your operator secret.

### Fixed

- **Duplicate broadcasts count as success, not failure.** A transaction already in the mempool was being reported as a failed broadcast, which could make a client rebuild and resend it on the same inputs — a self-inflicted double-spend. An "already known" response is now correctly treated as success.
- **Unparseable relayed transactions no longer crash the bridge.** A non-standard or oversized transaction on the relay path could throw an unhandled error and take the process down; it is now skipped.
- **x402 payment replay fixed.** The atomic claim relied on a LevelDB put option that is silently ignored, so a claim never actually blocked a replay. Claims are now enforced with a read-check under an in-process lock. Adds fulfillment-aware receipts: a route can leave a receipt open until it has delivered a real answer, so a caller isn't charged for a failed response.
- **Teranode feed pinned to a working version.** `@bsv/teranode-listener` is now pinned to exactly `1.0.1`; a newer release does not connect to the current public network and would silently kill the feed. A reconnect circuit-breaker also stops the underlying package's unbounded reconnect loop from pegging CPU on a resource-tight host when the feed is unreachable.
- **Config is validated at load time** — a mistyped `personal`, `startGossipListener`, or `statusBindAddress` field now fails loudly instead of misbehaving later.

### Changed

- **No hosted default endpoints.** The generated config no longer defaults `spvEndpoint` or `crawlerUrl` to a hosted URL — both are empty by default, and registry / crawler peer discovery is skipped (falling back to DNS seeds + the built-in fallback nodes) unless you set your own. The bridge never phones a default host.
- **Unhandled errors now exit the process** so a supervisor (systemd `Restart=always`, pm2, docker restart-policy) can restart cleanly, instead of leaving the bridge wedged. **This is a behavior change from 5.2.x:** if you run the bridge bare with no supervisor, set `BRIDGE_SURVIVE_UNHANDLED=1` to keep the previous log-and-continue behavior.

## 5.2.0 — 2026-07-02

**Operating modes + mesh efficiency.** Adds an invs-only operating mode (`fetchGlobalTxs`) for bridges that don't need the full global transaction feed, origin-tagged mesh announcements, and per-transaction log sampling to reduce load on resource-constrained bridges.

## Unreleased

**BRC payments, fix round 2.** A definite ARC refusal is final (no WhatsOnChain second opinion); ARC and WhatsOnChain base URLs and the network are configurable (`upstream.*`); a sweep abandon checks the old sweep first and builds nothing; sweep liveness checks run before the input cap, in parallel batches under a deadline; the hourly claim cleanup re-reads each key under its lock; paths are normalised once (`/v1/t%78`); outpoint claims follow signature verification; the peek bucket is configurable.

**BRC compatibility, group A.** Three features, each on by default with its own off switch:

- **ARC-shaped broadcast** (`POST /v1/tx`, `POST /v1/txs`, `GET /v1/tx/:txid`, `GET /v1/policy`). Off with `arc.enabled: false`. A bridge bound to loopback serves it freely; any other bridge needs the status secret (the SDK ARC `apiKey`) or a payment. `arc.access` is `auto` (default), `auth-or-paid` or `open`.
- **`/spv/:txid?format=bump|beef|atomic-beef`** with a root check against the bridge's own validated header. Off with `spv.formats: false`. The answer without a `format` query is unchanged.
- **Chain tracker routes** (`POST /api/v1/chain/merkleroot/verify`, `GET /api/v1/chain/tip/longest`, `GET /chain/header/:height`) served from a header chain the bridge validates itself (BSV P2P only). Off with `chainTracker.enabled: false`.

**BRC compatibility, group B (payments and identity), fix round 1.** A payment counts as accepted only on the strong rule (ARC ACCEPTED_BY_NETWORK, SEEN_ON_NETWORK or MINED, or a WhatsOnChain 200; a P2P getdata never counts) and every input outpoint of a payment is claimed once. The sweep uses the same rule, keeps an unaccepted sweep as `sweeping` and rebroadcasts the same bytes, marks dead coins `dead`, defaults to 100 sat/kB and leaves out inputs worth less than about twice their fee. Grace on `/v1/tx` covers only a subset of the paid submission. A `not-broadcast` payment can be presented again. See the operator handbook, section "BRC payments and identity: operator notes".

Also: wider CORS header list, constant-time status secret compare, `bridge.brc` in `/status`, a new `vheaders` database sublevel (older code ignores it).

### Security

- The handshake refuses hello and challenge nonces that are not 64 lowercase hex characters, so it cannot be used to sign attacker-shaped bytes; the `/identity` and `endpointsSig` signed texts carry a domain tag and `/identity` names the host asked.
- Anonymous (onion, front) `/status` and `/discover` are built from a field allowlist.
- Onion-only origin protection: restricted broadcast off by default, no BSV P2P lookup or relay for restricted requests, miner calls and the onion update-endpoint record through Tor or not at all, onion-only listeners on loopback, P2P inbound and public-IP lookup off with any onion endpoint or front.
- Registry records count only if signed by the key they name and not dated more than two hours ahead. The check is now complete: the output the signing input spends must be P2PKH to that key, the unlocking script must validate (SDK `Spend`, SIGHASH_ALL), and a record whose source output cannot be fetched does not count. It applies to the beacon backfill, the live watcher and the registry scanner.
- An onion-only bridge refuses to start unless `tor.dial` is `"all"` with `tor.socks`, or `tor.allowClearDial: true` is set (loud warning at start and in `/status`).
- `register`, `deregister` and `publish-reachability` from an onion identity go through ARC over Tor or are refused with the transactions printed; the operator routes pass the dial policy (including `POST /update-endpoint`).
- Onion-only: transactions received from BSV P2P are not announced to mesh peers unless `p2p.relayToMesh` is true.
- The hello's `endpoints` are no longer treated as proved; alternates come only from a valid announce `endpointsSig`. `refuseLegacyHello` (default on for an onion-only bridge) refuses a hello with no nonce or versions.
- `isPublicEndpoint` and the dnsaddr filter handle IPv6 literals (loopback, ULA, link-local, multicast, documentation, mapped and embedded private IPv4).
- Fail loud: errors on the restricted listener and the mesh status listener are logged; a failing mesh status handler answers 500 instead of hanging; a provider call refused for lack of Tor says why once; the app SSL check is skipped under `tor.dial: "all"`.
- Under `tor.dial: "all"`: provider fetches, `/mesh/proxy` and the crawler go through Tor (crawler URL configurable); `dnsaddr` is off unless named; dnsaddr results are filtered to public targets and capped at 16. `torHttpGet` has a total deadline; SOCKS replies are checked; circuits are separated per destination.

- Round 3: with `p2p.relayToMesh` off, P2P-origin transactions are not marked seen and are refused to `tx_request` and treated as unseen on announce (no probe oracle). `POST /send` goes through Tor/ARC for an onion identity, and UTXOs are marked spent after acceptance. Onion detection fails closed (an unreadable `onion.hostnameFile` counts as onion). Front setups that dial directly get a start warning. The hello's primary endpoint cannot replace a signed-announce, registry or seed endpoint. Operator broadcast on an onion-only bridge with Tor uses Tor only. Registry parent fetches retry with a bound and an unverifiable record leaves the key unknown instead of letting an older record win (`unavailable` verdict, scanner `unknownKeys`). The opt-out warning is only in the authenticated `/status`. More reserved IPv6 ranges.

- Round 4: `cli.js` parses again (the explorer retry block had landed above the shebang); the lookup moved to `lib/fetch-raw-tx.js`, so a 429, 5xx or timeout on a record's parent now gives the `unavailable` verdict in the bridge, with the per-minute cap for the live watcher. The x402 transaction lookup skips local-only transactions. A config with no endpoint at all is treated as onion for sends and publishes. A test runs `node --check` on every source file.

### Fixed

- With Tor off, seeds listed in `seedPeers` are read for `/discover` even on a private or loopback address (restores upstream behaviour for LAN, regtest and private meshes).

### Added

- Onion endpoint support: `lib/socks-agent.js` (in-tree SOCKS5, name resolved at the proxy, fail closed), `tor.*` config (`socks`, `dial` onion/all/off, `preferOnion`, `isolate`), `onion.hostnameFile`, onion-aware `isPublicEndpoint` and a soft cap on onion peers.
- Optional further endpoints (`endpoints`) in the on-chain record, the hello and the announce (`endpointsSig`); unmodified bridges ignore them.
- Leaf mode extends the existing `leafMode`: automatic fallback when there is no usable endpoint, `p2p.inbound`, `p2p.listenPort`, `p2p.advertiseIp`.
- `relay-bridge update-endpoint`, `relay-bridge check-endpoint`, `POST /update-endpoint`.
- Restricted mesh status listener with `/status`, `/discover`, `/health` and the wallet routes `GET /identity`, `GET /broadcast/price`, `POST /api/broadcast`; `GET /identity` is also on the status server and the mesh port.
- `trustedInboundSources` and `preAuthPerTrustedSource` for fronts.
- Teranode: runtime `/dnsaddr` resolution, three more static peers, unique-peer counter, filling to `teranode.targetPeers`, a persisted peer list, per-address dial errors, `/topology` labels.
- Packaging for a dedicated Tor instance and a VPS front; `docs/onion-and-vps.md`; `scripts/check-endpoint.mjs`, `scripts/tor-mesh-test.mjs`.

### Changed

- Failed endpoints are probed with a doubling delay (1 minute to 6 hours) instead of on every refresh.
- The on-chain registry is read by record timestamp, not by read order.
- `register` refuses a private, loopback, template or malformed-onion endpoint before building a stake bond.
- `relay-bridge init` does not ask an outside service for the public address unless `--public` is given.
- The Teranode DHT protocol id is no longer forced.

## 5.1.1 — 2026-06-16

**Broadcast-trust fix + RNG fix + Forest dashboard art.** The bridge no longer treats an ARC HTTP 200 as a successful broadcast — it now requires a real network txStatus — so transactions ARC merely STORED (never relayed) are caught and fall through to the next path instead of being silently lost. It also fixes a crypto-RNG crash that broke the test suite and key generation on Node builds without the Web Crypto global (issue #8), and ships the Forest dashboard tab's art assets. Node 20+ is now required. Drop-in upgrade from 5.1.0 — your config and data are preserved.

### Fixed

- **ARC "STORED" broadcasts no longer counted as success.** ARC returns HTTP 200 + a txid even for a transaction it has only *stored* (persisted but never relayed to the network → permanently lost). The bridge accepted any 200/`res.ok` as broadcast success, silently losing those txs. Broadcast acceptance now gates on the ARC response `txStatus`: only `SENT_TO_NETWORK`, `ACCEPTED_BY_NETWORK`, `SEEN_ON_NETWORK`, or `MINED` count as relayed — i.e. only once a node has actually taken the transaction. A merely-stored or merely-announced status (`STORED`, `ANNOUNCED_TO_NETWORK`, `REQUESTED_BY_NETWORK`) or anything unknown is rejected, and the broadcast falls through to the next path. Covered by a new unit test (`test/arc-relayed.test.js`).
- **Forest dashboard tab art.** The Forest visualization referenced six image assets (forest floor + bridge/app/peer/ghost mushrooms + spore particle) that were never committed, so the dashboard rendered with broken images. The assets are now included.
- **@bsv/sdk RNG crash on older Node fixed (issue #8).** Running the test suite (or the bridge) on a Node build that doesn't expose the Web Crypto API as a global threw `No secure random number generator is available in this environment` from `@bsv/sdk` the moment a key was created (`PrivateKey.fromRandom`) — the SDK's `require('crypto')` fallback is dead code under ESM, so it fell through to a stub that throws. The bridge now installs a Web Crypto global from `node:crypto` (`crypto-polyfill.js`) before `@bsv/sdk` loads — at CLI startup and in the test runner — so key generation works on every supported Node version. Thanks @DanielKrawisz for the report.

### Changed

- **Node 20+ required (`engines`).** `package.json` now declares `engines.node >= 20.0.0` (was `>=18`) — Node 20 is the current LTS and the version where the Web Crypto global the SDK relies on is standard. A CI workflow runs the test suite on Node 20 and 22.

## 5.1.0 — 2026-05-31

**The "run a full federation bridge from anywhere" release.** Native IPv6 peering means you can run a complete, mesh-participating bridge from a home connection — even behind CGNAT — not just a VPS. Plus three memory-leak fixes proven on the production federation. Drop-in upgrade from 5.0.2 — your config and data are preserved.

```bash
npm install -g @relay-federation/bridge@5.1.0
# then restart your bridge
```

### Added

- **Native IPv6 peering — run a full federation bridge from home.** The bridge now connects to IPv6 BSV peers and listens dual-stack (`::`) for inbound connections: AAAA records are resolved alongside A records for seed peers, and IPv6 addresses received via BSV `addr` gossip are parsed and used (link-local, ULA, multicast, and unspecified addresses are filtered; only globally-routable addresses are kept). This is the headline: a bridge on a home machine can now be a **full mesh participant** — accepting inbound gossip, relaying, registered on-chain — reachable over IPv6 even when your ISP gives you no inbound IPv4. Set `"host": "::"` in config to bind dual-stack. One of the production federation bridges runs exactly this way from a residential connection.

  **Why IPv6 and not IPv4?** Because IPv4 *can't* run a full bridge from home. The world is out of IPv4 addresses, so consumer ISPs (all cellular/5G home internet, most residential fiber/cable) put you behind **Carrier-Grade NAT** — hundreds of customers share one public IPv4. You get no public IPv4 of your own, so nothing can reach you inbound and port forwarding can't fix it (the NAT is upstream at the ISP, not on your router). A home bridge on IPv4 is stuck outbound-only. IPv6 has no such scarcity (2^128 addresses), so there's no CGNAT — every device gets a real routable address and inbound works. If your ISP firewalls inbound IPv6 too (e.g. T-Mobile Home Internet — we hit this on a real line), a tiny IPv6 VPS as a **WireGuard hub** tunnels a routable address to your home machine over UDP (which punches through CGNAT). Full explanation + both setups in the **Bridge Operator Handbook → IPv6 Support**.
- **`--personal` mode (optional, lesser alternative).** If you do *not* want a full mesh bridge and instead want an outbound-only node — broadcasts and reads, but no inbound gossip listener and a localhost-only dashboard — start with `relay-bridge start --personal` (or `"personal": true` in config). This is a deliberately smaller mode for a private node; the default and recommended setup is a full federation bridge (above). Explicit `statusBindAddress` / `startGossipListener` config values always win.

### Fixed

- **Federation gossip memory leak (perMessageDeflate)** — every federation WebSocket connection allocated a zlib deflate context in C-allocated memory (invisible to V8 heap snapshots) that grew under traffic. `perMessageDeflate` is now disabled on both the inbound WebSocket server and outbound client connections, eliminating the leak. Any operator running federation gossip should upgrade for this fix alone.
- **Per-peer memory leak on BSV P2P churn** — disconnected BSV peers retained their socket buffer, pending-request maps, and broadcast-expiry timers via lingering closures, leaking C-allocated (`external`) memory under peer-discovery churn (hundreds of short-lived "dropped before handshake" connections per hour). Peers now release these resources on disconnect. Validated over 8+ hours: external memory stays bounded (~6–13 MB) instead of stepping up to 100+ MB and never recovering.
- **Unbounded peer-discovery sets** — the BSV node client's address pool and blacklist are now size-capped LRU maps (defaults: 50,000 addr / 10,000 blacklist, configurable via `maxAddrPool` / `maxBlacklist`) instead of unbounded sets, preventing slow heap growth on bridges exposed to heavy peer-discovery traffic.

### Changed

- **Port architecture** — federation gossip and BSV P2P are cleanly separated (gossip on the configured `port`, BSV P2P inbound on 8333), avoiding the `EADDRINUSE` collision that could silently disable one protocol when both ran on the same port.

### Operational note — journald → syslog log volume

Bridges emit a high volume of broadcast-attempt log lines. On systemd hosts, journald forwards these to `/var/log/syslog` by default, which can fill the disk on small VPSes and cause an OOM cascade. Add this drop-in to stop the forwarding:

```
# /etc/systemd/journald.conf.d/zz-no-syslog-forward.conf
[Journal]
ForwardToSyslog=no
```

Use a `zz-` prefix — vendor drop-ins ship at `/usr/lib/systemd/journald.conf.d/syslog.conf`, and conf.d files merge with digits sorting before letters, so a `99-` prefix loses to `syslog.conf` while `zz-` wins. Then `systemctl restart systemd-journald`.

---

## 5.0.2 — 2026-05-17

- Fix: `sessionRelay is not defined` reference left over from the session-layer removal in 5.0.0 (PR #7, thanks @torusJKL).

## 5.0.1 — 2026-05

- Dashboard port fix + gamma flap-fix shutdown lifecycle + Indelible-leak guard.

## 5.0.0 — 2026-05

- Remove session layer; license set to BSL-1.1.
