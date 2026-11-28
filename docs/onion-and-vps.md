# Onion, VPS and leaf mode

This guide covers three ways to run a bridge when you do not want to open a port on your home connection, and what each one shows to other people. Everything here is optional. A config with none of these keys behaves as it did before, with two exceptions: failed endpoints are now backed off instead of retried every minute, and the on-chain registry is read by timestamp instead of by read order.

## Contents

1. The three ways to run
2. Onion service
3. Config keys
4. VPS front
5. Leaf mode
6. Changing the endpoint
7. Checking an endpoint
8. What is not hidden
9. Compatibility
10. Teranode peers

## 1. The three ways to run

| Way | Needs | Advertises | Inbound |
|---|---|---|---|
| Leaf | nothing | nothing | none |
| Onion | Tor | a `.onion` endpoint | through Tor only |
| Public | a reachable host or a VPS front | a normal `ws://` endpoint | open port |

A bridge can advertise more than one endpoint. The primary `endpoint` stays the one string every bridge understands; further endpoints (for example an onion next to a VPS address) go in `endpoints`.

## 2. Onion service

A v3 onion service fronts the mesh WebSocket listener on loopback. The bridge advertises `ws://<56 characters>.onion:8333`. No inbound port opens.

### 2.1 Run a dedicated Tor instance

Files are in `packaging/` (they are not installed for you):

- `packaging/tor/relay-bridge-tor.torrc`
- `packaging/systemd/relay-bridge-tor.service`
- `packaging/systemd/relay-bridge-tor-wants.conf` (a drop-in that makes the bridge start after Tor without requiring it)

Replace `__ROOT__` (the directory for this Tor instance, for example on a data volume) and `__USER__` (the bridge's service user), then:

```
mkdir -p __ROOT__/data __ROOT__/hs
chmod 700 __ROOT__/data __ROOT__/hs
cp packaging/tor/relay-bridge-tor.torrc __ROOT__/relay-bridge-tor.torrc   # after editing
sudo cp packaging/systemd/relay-bridge-tor.service /etc/systemd/system/    # after editing
sudo systemctl daemon-reload
sudo systemctl enable --now relay-bridge-tor.service
cat __ROOT__/hs/hostname
```

A dedicated instance keeps the onion key on a volume you control and keeps the bridge's circuits apart from other programs. The unit uses SOCKS port 9052 and no control port.

### 2.2 Back up the key first

The key is `__ROOT__/hs/hs_ed25519_secret_key`. Add the whole `hs` directory to your encrypted backup before you publish the address anywhere. Losing the key loses the address; the fix is then a new address and one `update-endpoint` record. Theft of the key lets someone answer at your onion address; they still cannot pass the handshake as your bridge (that needs the bridge key), so the damage is denial of service and metadata, not impersonation. The onion key is separate from the bridge wallet key and is never written to the bridge config.

### 2.3 Bridge config

```json
{
  "host": "127.0.0.1",
  "onion": { "hostnameFile": "/path/to/__ROOT__/hs/hostname" },
  "tor": { "socks": "127.0.0.1:9052", "dial": "all" }
}
```

`"dial": "all"` with `tor.socks` is **required** for an onion-only bridge (an onion endpoint and no clearnet one): the bridge refuses to start without it, because with `"onion"` or no Tor it would dial clearnet mesh peers directly and each of them would see your home address next to the same public key the onion serves. To run that way anyway, set `tor.allowClearDial: true`; the bridge then starts with a loud warning, which is also shown in the authenticated `/status` (`bridge.warnings`, not in the anonymous view) until you remove the key. A VPS-front bridge (`trustedInboundSources`) or an onion beside a clearnet endpoint that still dials directly gets the same warning at start; it is not a refusal, so existing front setups keep working. Set `tor.socks` with `tor.dial: "all"` to clear it. `"dial": "all"` sends every mesh dial and every HTTP call the bridge makes to a provider through Tor (see section 8 for exactly what does and does not). `"onion"` sends only `.onion` dials through Tor and leaves everything else direct.

`host: 127.0.0.1` makes the mesh listener bind loopback only (an onion-only bridge does this by default, and binds the status port to loopback too, unless `host` or `statusBindAddress` say otherwise). `onion.hostnameFile` fills the onion endpoint from Tor's file. If you have no clearnet endpoint, the onion becomes the primary endpoint; if you have one, it stays primary and the onion goes in the list.

A bridge with an onion endpoint, or with `trustedInboundSources` set (including a VPS front with an onion), turns off BSV P2P inbound and the public-address lookup by default (see `p2p.*` below). The mesh listener and the BSV P2P listener both ask for port 8333 by default; on a host where the mesh listener holds 8333 only one of them wins, so BSV P2P inbound is in practice off unless you set `p2p.listenPort` to another port.

### 2.4 Status port on the onion (optional)

The full status server (dashboard, operator routes, broadcast, payment routes, mesh proxy) is never exposed on the onion. If you want peers to read `/status` and `/discover` over the onion, set `onion.exposeStatus: true`. That starts a second small listener, on `127.0.0.1:9334` by default, that answers only `GET /status` (the anonymous view), `GET /discover` and `GET /health`. Every other path answers 404 and every other method 405, and it never checks the status secret. Uncomment the `HiddenServicePort 9333 127.0.0.1:9334` line in the torrc to map it.

### 2.4a Wallet-facing routes

A wallet that lists public bridges needs to verify a bridge, see the price of a broadcast and send one, all over HTTP and possibly over an onion or a front. These routes exist for that:

| Route | Where | What |
|---|---|---|
| `GET /identity?nonce=<16-128 hex>` | status server, restricted listener, and the mesh WebSocket port (plain HTTP GET) | The bridge key, its advertised endpoints and your nonce, signed by the bridge key. `/status` is not signed, so use this to check you reached the right bridge. |
| `GET /broadcast/price` | status server, restricted listener | The cost of one broadcast from the existing x402 price table (`satoshis`, `payTo`, `routes`). 0 when payments are off or the route is free. Asking costs nothing. (`GET /price` is the existing exchange-rate route and is unchanged.) |
| `POST /api/broadcast` | status server, restricted listener | The existing broadcast route. On the restricted listener it never honours the operator secret and the x402 gate applies, so it runs under the same payment rules as on the status server for any anonymous caller. Set `meshStatus.broadcast: false` to leave it out. |

The signed text of an identity answer is `identity:<pubkey>:<endpoint,endpoint,...>:<nonce>:<timestamp>`, hex-encoded UTF-8, signed with the same code as the mesh handshake (`signHash` / `verifyHash`). Verify it with the bridge's public key, check the nonce is the one you sent and the timestamp is recent.

The x402 dialect is unchanged: send `X-402-Proof: <txid>`; a 402 answer carries `scheme: "bsv-direct"` and `satoshis`.

The ARC-shaped `POST /v1/tx` is not mounted yet. To add it, put `['POST', '/v1/tx']` in `RESTRICTED_WALLET_ROUTES` (lib/status-server.js) once the status server handles it; the restricted listener also has a `mount(method, path, handler)` hook.

### 2.5 Dialing out through Tor

`tor.socks` turns on onion dials, through a small SOCKS5 client built into the bridge (no extra dependency). The name is sent to Tor as a domain name; it is never looked up locally. If Tor is down the dial fails; there is no fallback to a direct connection.

`tor.dial`:

- `"onion"` (default when `tor.socks` is set): only `.onion` endpoints go through Tor.
- `"all"`: every mesh dial, every mesh HTTP read (peer `/status` and `/discover`), `/mesh/proxy`, and every HTTP call to a block explorer, miner API or the peer crawler goes through Tor, so none of them sees your home address. Cost: more latency, and plain `ws` traffic leaves the Tor network at an exit node, which can watch or alter relay messages (not the signed handshake). BSV P2P and Teranode connections are not affected: they still come from your own address (section 8).
- `"off"`: no Tor use; onion endpoints are skipped.

With `tor.dial: "all"` and no `tor.socks` the bridge refuses to start.

## 3. Config keys

All optional.

| Key | Default | Meaning |
|---|---|---|
| `endpoint` | existing | Primary advertised endpoint. |
| `endpoints` | none | Further advertised endpoints, at most 4, each at most 128 bytes. |
| `leafMode` | automatic | `true`: no endpoint, no inbound, no announce. `false`: never fall back to a leaf. Unset: leaf only when there is no usable endpoint. |
| `tor.socks` | none | `"host:port"` of Tor's SOCKS5 port. Setting it enables onion dials. |
| `tor.dial` | `"onion"` with `tor.socks`, else `"off"` | Which mesh dials use Tor: `"onion"`, `"all"`, `"off"`. |
| `tor.allowClearDial` | `false` | Only for an onion-only bridge: start even though `tor.dial` is not `"all"` (clearnet peers then see your home address next to the onion key). Prints a warning at start and shows it in the authenticated `/status`. |
| `tor.preferOnion` | `true` | Try a peer's onion endpoint before its clearnet one. |
| `tor.isolate` | `true` | Separate SOCKS credentials per purpose, so Tor uses separate circuits. |
| `onion.hostnameFile` | none | Path to Tor's `hostname` file; fills the onion endpoint. |
| `onion.port` | `8333` | Onion port used in the advertised endpoint. |
| `onion.exposeStatus` | `false` | Start the restricted mesh status listener. |
| `meshStatus.broadcast` | `true`, `false` when onion-only | Mount `POST /api/broadcast` on the restricted listener. |
| `p2p.crawlerUrl` | built-in crawler | Peer crawler URL; `null` or `""` turns it off. Goes through Tor under `"all"`. |
| `p2p.relayMeshTx` | `false` when onion-only | Relay mesh transactions to BSV peers from an onion-only bridge. |
| `p2p.relayToMesh` | `true`; `false` when onion-only | Announce transactions received from BSV P2P to mesh peers. Turning it on for an onion-only bridge lets a BSV P2P peer that sees your home address send a unique transaction on its own connection and watch your onion's mesh link for the matching announce, which links the onion to the address. When it is off, those transactions reach the local address watcher only: they are not marked seen, a mesh `tx_request` for one is refused like an unknown transaction, and a mesh announce of the same txid is handled exactly as for an unseen one, so a mesh peer cannot tell them apart. |
| `refuseLegacyHello` | `true` when onion-only, else `false` | Refuse an inbound mesh hello that has no nonce or versions (it proves nothing about the key it names). Off by default elsewhere because bridge releases before 0.1.3 (March 2026) send that form. |
| `meshStatus.enabled` | `false` | Start the restricted listener without an onion (for a VPS front). |
| `meshStatus.broadcast` | `true` | Mount `POST /api/broadcast` on the restricted listener. |
| `meshStatus.port`, `meshStatus.bind` | `9334`, `127.0.0.1` | Where the restricted listener binds. |
| `host`, `port` | existing | Mesh listener; use `127.0.0.1` for onion-only. |
| `trustedInboundSources` | none | Addresses of fronts (Tor, a VPS tunnel) whose connections share one source address. |
| `preAuthPerTrustedSource` | `64` | Pre-auth connection cap for those; the default per address stays 10 and the total stays 300. |
| `onionPeerShare` | `0.5` | Soft cap on onion peers: at most this share of connected peers once there are 8 or more. |
| `p2p.inbound` | `true`; `false` for a leaf or an onion-only bridge | BSV P2P inbound listener. |
| `p2p.listenPort` | `8333` | Port of that listener. Set it apart from the mesh port to get real inbound. |
| `p2p.advertiseIp` | `true`; `false` for a leaf or an onion-only bridge | Look up and advertise your public address to BSV peers. |


## 4. VPS front

A VPS front is a rented machine that forwards the mesh port to your bridge at home. You start the link from home, so no port opens at home. The front holds no bridge key and no wallet: it can watch and drop traffic but cannot pose as your bridge, because the handshake is signed with a key it does not have. The provider can read disks and traffic, can be ordered to hand over data, and can switch the box off. The mesh carries public chain data, but treat the VPS as a third party.

The smallest plan is enough (1 vCPU, 512 MB to 1 GB). Only mesh WebSocket traffic crosses it; BSV P2P traffic does not. The bridge works without it: without the front it is still an onion bridge or a leaf.

Files are in `packaging/vps/`; read `packaging/vps/README.txt`.

### Variant A: onion link (the provider never learns your home address)

The VPS runs a Tor client and `socat` that forwards public port 8333 to your bridge's onion service. No tunnel and no key on the VPS; the front can be rebuilt anywhere in minutes. Files: `front-tor.torrc`, `front-onion-link.service`. Latency is that of Tor.

On the bridge: `"trustedInboundSources": ["127.0.0.1"]` (connections arrive from Tor on loopback).

### Variant B: WireGuard from home (faster; the provider learns your home address)

Home starts a WireGuard tunnel and keeps it alive; the VPS forwards 8333 and 9333 through it. Files: `front-wireguard.conf`, `home-wireguard.conf`, `front-nftables.conf`. Port 9333 on the VPS is forwarded to the restricted status listener (`meshStatus.enabled: true`, port 9334), never to the full status server. Use plain WireGuard; do not use a third-party mesh VPN for this.

On the bridge: `"trustedInboundSources": ["10.77.0.1"]` (the VPS tunnel address in the example files).

Then advertise the VPS: `"endpoint": "ws://<vps host>:8333"` and `"endpoints": ["ws://<onion>.onion:8333"]` (or the `onion.hostnameFile` key). A clearnet endpoint in the primary field and the onion in the list means unmodified bridges never see the onion.

### Smoke test

- On the VPS, the forwarder is up and the link to home answers.
- From the bridge host: `relay-bridge check-endpoint ws://<vps>:8333` passes.
- From a third network: a WebSocket upgrade to `<vps>:8333` succeeds, and `GET http://<vps>:9333/status` returns the bridge key while no operator route answers.
- Take-down drill: stop the VPS. The bridge keeps its onion peers and its status shows the clearnet endpoint failing its self-check.

## 5. Leaf mode

A leaf dials out and advertises nothing: no mesh listener, no BSV P2P inbound, no public-address lookup, no gossip announce, no endpoint in `/status` or `/discover`.

- Turn it on with `"leafMode": true`. With `leafMode` unset it also starts automatically, with one log line, when `endpoint` is missing, is the init template, or is a loopback or private address. `"leafMode": false` turns the automatic fallback off.
- `relay-bridge init` no longer asks an outside service for your public address; use `relay-bridge init --public` for that. Without it the config holds a template endpoint and the bridge starts as a leaf.
- The mesh hello must still carry an endpoint (peers reject an empty one), so a leaf sends the placeholder `ws://0.0.0.0:0`. Unmodified peers accept it: the handshake check only needs a non-empty endpoint. If such a peer probes it, the probe fails at once on its own machine with a refused connection; no name is looked up and no packet is sent. A `.invalid` name was rejected as a placeholder because it would be sent to the peer's DNS resolver. Bridges from this fork refuse both forms and never put them in a directory.
- A registry record counts only if the key it names signed its own transaction (an input unlocked by that key) and its timestamp is at most two hours past the block time (or the current time when the block time is not known). Records written by anyone else for your key, or dated far ahead, are ignored.
- A bridge that checks the registry accepts only registered keys. A leaf that wants to pass that check needs an on-chain record, and a record needs an endpoint. A leaf with Tor can register its onion.
- `config.endpoint` is never changed by leaf mode, and `register` still publishes it, with a note.

## 6. Changing the endpoint

The home address already on chain cannot be erased: the record sits in a mined transaction, and copies exist in peers' caches and logs. It can only be superseded.

- `relay-bridge update-endpoint [--dry-run] [--stake-txid <txid>] [--endpoint <url>]` writes an ordinary `register` record with the new endpoint (and `endpoints` / the onion from `onion.hostnameFile`), a new timestamp and the `stake_txid` of your current record. It leaves the stake bond output unspent. `--dry-run` builds the transaction and prints its id without broadcasting. Without `--stake-txid` it looks up your current record. It is also available as `POST /update-endpoint` (operator).
- It is public, permanent and costs a fee. Run it only when you mean it.
- Do not deregister a key that should stay in the mesh: a deregistered key is refused by every bridge that checks the registry.
- The fork reads the registry by timestamp, so the newest record wins for every read order. Unmodified bridges read in store order and may keep the old record until upstream changes; live gossip and the hello carry the new endpoint to every connected peer at once.
- `register` and `update-endpoint` refuse an endpoint that is a loopback or private address, the init template, a `.invalid` name or a malformed onion name, before anything is built.
- The only full break from an old address is a new bridge key with a new bond that never carried it.

## 7. Checking an endpoint

`relay-bridge check-endpoint [ws://url ...]` (or `node scripts/check-endpoint.mjs`) dials each of your advertised endpoints, an onion through Tor, sends a hello with a fresh nonce, and checks that the challenge answer is signed by your own key. That proves the address leads to this bridge. It does not complete the handshake. Exit code 1 if any check fails.

Also check that `ss -ltn` shows the mesh listener on loopback only (onion-only) and that your firewall rules are unchanged.

### Two-bridge test over Tor

`scripts/tor-mesh-test.mjs` runs two throwaway bridges over a throwaway onion service. It uses the real Tor network, so it is operator-run:

```
node scripts/tor-mesh-test.mjs --tor /usr/bin/tor
```

It starts its own Tor instance in a temporary directory, with its own keys and a private mesh id, so there is no registry scan and no contact with the real mesh. It checks the handshake over the onion, an announce, 10 pings and a reconnect after the Tor stream is cut, then stops Tor and removes the directory.

## 8. What goes through Tor and what does not

Under `tor.dial: "all"` (Tor reachable at `tor.socks`; if it is not, these calls fail, they never fall back to a direct connection):

- Goes through Tor: every mesh WebSocket dial and probe; peer `/status` and `/discover` reads; `/mesh/proxy`; every HTTP request to a block explorer, GorillaPool, ARC or the peer crawler (the bridge replaces `fetch` for the whole process, so SDK calls are covered too); the public-address lookup if you turn it on. Local and private addresses are always direct.
- Does not go through Tor, and shows your home address to those peers:
  - **BSV P2P**: connections to BSV nodes are plain TCP from your own address, in both directions. Nothing in this bridge changes that.
  - **Teranode libp2p**: connections to Teranode peers are made from your own address.
  - **System DNS**: the BSV P2P seed names are resolved by the system resolver, which sees this machine ask for them. `/dnsaddr` names are TXT records, which Tor cannot resolve; so under `"all"` the Teranode `dnsaddr` lookup is off unless you name it in `teranode.dnsaddr` yourself (an explicit value is your decision to accept the lookup).
- Under `tor.dial: "onion"` only `.onion` endpoints go through Tor; clearnet mesh dials and all provider calls are direct.

An onion-only bridge adds origin protection for a transaction that arrives through the onion or a front (a restricted request):

- `POST /api/broadcast` on the restricted listener is off by default; `meshStatus.broadcast: true` turns it on.
- When on, a restricted request never causes a BSV P2P lookup or relay. The miner and explorer calls it needs go through Tor, or fail when there is no Tor route. A mesh relay of it happens only under `"all"`.
- A transaction that reaches the bridge from the mesh is not relayed to BSV peers (set `p2p.relayMeshTx: true` to bring that back).
- `relay-bridge update-endpoint`, `register`, `deregister` and `publish-reachability` (and their `POST` routes) from a bridge whose endpoint is an onion send through ARC over Tor, or refuse and print the transaction(s) so you can send them from elsewhere. `register` sends the stake bond and the registration this way, in order. They never use BSV P2P, because the first node to see a signed transaction would learn which address it came from.
- Transactions received from BSV P2P are not announced to mesh peers (`p2p.relayToMesh`, above).
- The app SSL certificate check behind `GET /apps` is a direct TLS connection, so under `"all"` it is skipped (one log line says so).
- Because BSV P2P and Teranode stay direct, an onion-only bridge that is also running them still shows its home address to those peers. Run a bridge that must stay hidden with the BSV P2P inbound listener off (the default) and accept that outbound P2P connections reveal the address to the nodes it connects to, or run it from a host whose address you do not mind showing.

The anonymous `/status` and `/discover` (onion, front) are built from a fixed list of fields: no direct peer list, Teranode addresses, dial errors, operator label or machine facts.

Limits of the Tor routing that are not bugs:

- The Tor fetch used under `"all"` returns only `ok`, `status`, `headers.get`, `text` and `json`. It follows no redirects and reads at most 8 MB per response, so a very large explorer response (a full block) can fail under `"all"` where it works direct. A caller that needed `arrayBuffer`, `body` or a `Request` object would not work; none does today.
- The anonymous `/status` still carries counters that move with mempool and Teranode activity (`txs.*`, `teranode.rejected`, `subtrees`). They are coarse and public, but someone who sends traffic to the BSV side and watches them can correlate. Leave the restricted `/status` off (`onion.exposeStatus: false`) if that matters to you.

Always true:

- The on-chain record is permanent and ties your onion address to your bridge key. The onion hides where the bridge is, not that this key runs one.
- Every connection through the onion or a front has one source address; set `trustedInboundSources` or ten half-open sockets block all inbound.
- An onion peer has no network address to classify, so the diversity check cannot spread onion peers by network; it caps their share instead.

## 9. Compatibility

- No existing message field, handshake or announce signature payload, CBOR required field, protocol version or port changed. The handshake now refuses a hello or challenge nonce that is not 64 lowercase hex characters (upstream sends 32 random bytes as hex, so nothing changes on the wire); otherwise the handshake would sign attacker-shaped bytes. The texts signed for `/identity` (now also naming the host asked) and for `endpointsSig` carry a domain tag, so a handshake signature can never verify as one of them.
- Every addition is an optional field that unmodified bridges ignore: `endpoints` in the on-chain record, the hello and the announce; `endpointsSig` in the announce. The tests decode a new record with an unmodified copy of the upstream decoder and feed a new announce to an unmodified announce receiver.
- A fork bridge trusts further endpoints only from the on-chain record or from an announce whose `endpointsSig` verifies. The `endpoints` field of a hello is still sent but is not trusted: the handshake signs only the two nonces, so a relay in the middle could attach its own list. Relayed peer lists are not trusted for them.
- A hello with no nonce or versions is still accepted by default (releases of the original bridge before 0.1.3 send it); `refuseLegacyHello` refuses it and is on by default for an onion-only bridge. Every release from 0.1.3 on sends nonce and versions.
- A registry record counts only if the output its signing input spends is P2PKH to the key the record names and the unlocking script validates (SIGHASH_ALL). If that output cannot be fetched the record does not count: the beacon backfill reads it from the local store, the P2P node, then an explorer, and a record seen live is held to the same check. Old records that fail it are ignored.
- With Tor off, seeds you list in `seedPeers` are read for `/discover` even on a private or loopback address (LAN, regtest and private meshes keep discovery); only endpoints supplied by peers must be public.
- An unmodified bridge without Tor does not skip an onion endpoint cleanly: it retries a failed name lookup once a minute for ever. That is cheaper than dialing a firewalled home address, but it is not clean. Put a clearnet endpoint in the primary field and the onion in `endpoints` to avoid it.
- Tor adds latency. Response time is 20% of the peer score; at about a second of round trip the score stays far above the disconnect line.

## 10. Teranode peers

These keys are separate from the mesh and all optional (`teranode.*` in config).

| Key | Default | Meaning |
|---|---|---|
| `teranode.dnsaddr` | `"mainnet.bootstrap.teranode.bsvb.tech"` on mainnet, none elsewhere | `/dnsaddr` name(s) resolved at runtime (string or array; `false` turns it off). Env: `TERANODE_DNSADDR` (comma separated). Peers are dialed by host name, so a moved address is followed. Resolved at start and at most every 30 minutes; the old result is kept if DNS fails. |
| `teranode.dhtProtocol` | library default | DHT protocol id. The bridge no longer forces `/teranode/kad/1.0.0`, which upstream nodes do not answer. Env: `TERANODE_DHT_PROTOCOL`. |
| `teranode.targetPeers` | `4` (max 8) | The peer count to fill towards, from saved and discovered peers, preferring a hosting provider not yet held (soft cap of 2 per provider). |
| `teranode.minPeers` | `2` | Below this the bridge re-dials the bootstrap list and fills from saved and discovered peers. |
| `teranode.staticPeers`, `teranode.dhtBootstrap` | none | Extra multiaddrs (existing keys). |

Good peers are saved to `teranode-peers.json` in the data directory (atomic write, at most 30, public addresses only) and used when the bootstrap list is down. `/status` shows `discoveredPeers` as a count of unique peers (`peerEvents` is the old every-connect count), `lastDialErrors` (the last error per bootstrap address, so an id mismatch can be told from a refusal), and `dnsaddr` state. `/topology` adds the target, the dnsaddr state, connected public peers with a hosting-provider label and the dial errors.

The built-in list holds five BSVA entries. Three of them (the second and fourth OVH nodes and the Paris AWS node) carry peer ids copied from the dnsaddr records and were not verified by a libp2p handshake; libp2p checks the id when it connects, so a wrong one shows up in `lastDialErrors`. Runtime resolution replaces them when DNS works.

## 11. Round 3 notes

- Onion detection for sends fails closed: an identity counts as onion when `onion.hostnameFile` is set at all (even if the file cannot be read, which is common for a Tor-owned directory), when any configured endpoint is an onion, or when the endpoints cannot be resolved. `POST /send` takes the same route as `register`, `deregister` and `publish-reachability`: ARC over Tor, or a refusal that prints the transaction. UTXOs are marked spent only after the send is accepted.
- The hello's primary endpoint no longer replaces an endpoint vouched for by a signed announce, the on-chain registry or `seedPeers`. A move has to arrive through one of those.
- On an onion-only bridge that has a Tor route, the operator broadcast routes (`/broadcast`, `/api/broadcast`) use one path: no BSV P2P push from the home address, miner calls through Tor, and no "pushed over P2P" confirmation gossip. With `tor.allowClearDial` and no Tor route the old direct paths remain.
- Registry parent lookups retry a few times with a growing delay (a 404 is final), the live watcher is capped at 30 explorer lookups a minute, and a record whose parent could not be fetched leaves that key unknown until the next scan: an older record is never used in its place. The registry scanner returns `unknownKeys` for the same case.
- Reserved IPv6: `fec0::/10`, `100::/64`, 6to4 (`2002::/16`, by the embedded IPv4) and `::ffff:0:a.b.c.d` are refused like the others.

## 12. All-Tor mode

All-Tor mode makes the bridge open no direct connection of its own. BSV P2P (the node sockets behind `bsv-node-client`) and Teranode libp2p are both off; mesh dials, mesh HTTP reads and every provider call (ARC, WhatsOnChain) go through Tor. A BSV node, a miner or an observer on the network no longer sees the home IP at all.

**What it hides:** everything. Nothing in this process connects out except to the Tor SOCKS port (and loopback). There are no DNS seed lookups, no crawler, no good-peers dials and no inbound BSV P2P listener.

**What it costs:**
- No independent view of the BSV network. Headers and broadcasts depend on mesh peers and on providers, both over Tor, so they are slower and are only as available as those voices are.
- Headers: with P2P off, headers come from `lib/header-source.js`. A header is used only when its own proof of work holds, it links to the stored validated chain (or a kept side branch), it is not more than 2x easier than its parent, and enough voices sent the same one: the provider plus `headers.minAgreeWithProvider` (default 1) authenticated mesh peers, or `headers.minAgree` (default 3) authenticated mesh peers. A mesh voice counts only after the crypto handshake with a registered (or seed) key; allTor forces `refuseLegacyHello`. Branches are chosen by total work, not length, and a branch replaces the tip only with strictly more work; when agreed headers do not link to the tip the bridge asks again from 10, 20 ... 144 blocks below it, so a one-block reorg is followed. A voice's claimed height is never believed. The provider fallback keeps up near the tip (20 headers per poll); it is not a bulk sync. If no header advances, `/status` shows `headerSource.stale: true` with its age, and the log says `[headers] STALE`.
- No global mempool view: only transactions mesh peers announce are fetched. Broadcasts use ARC and WhatsOnChain (and the mesh) only; a payment is never accepted on a P2P getdata anyway.
- Teranode block and rejected-tx events are gone.
- Sends (`/send`, `/register`, `/deregister`, `/publish-reachability`, `/update-endpoint`, and the same CLI commands) go through Tor to ARC, or are refused with the transaction hex printed; they never open a BSV P2P connection. The CLI `fund` and `backfill` commands fetch through the Tor route too.

**How to enable:** in `config.json`:

```json
{
  "allTor": true,
  "tor": { "socks": "127.0.0.1:9050", "dial": "all" }
}
```

`allTor: true` implies `p2p.enabled: false` and `teranode.enabled: false`. The bridge refuses to start unless `tor.socks` is set and `tor.dial` is `"all"`, or if `p2p.enabled` / `teranode.enabled` is set to true next to it. To turn off only BSV P2P (leaving the other routes as `tor.dial` says), set `"p2p": { "enabled": false }`. Optional: `headers.minAgree` (1 to 5, default 3), `headers.minAgreeWithProvider` (1 to 5, default 1), `headers.provider: false` (mesh only), `headers.providerBase` (another WhatsOnChain-shaped https URL; http is refused at config load).

On start the log shows one line: `[ALL-TOR] no direct connections: BSV P2P off, Teranode off; headers from mesh+provider`. `/status` shows `bsvNode.enabled`, `teranode.enabled`, `allTor` (operator view) and `headerSource` (source, age, stale). The public view adds only `bsvNode.enabled` and `headerSource` source, stale and age.
