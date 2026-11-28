#!/usr/bin/env bash
#
# check-deps.sh — report version drift on dependencies that can affect mesh / Teranode wire
# behavior. A MAJOR bump in the libp2p stack, gossipsub, kad-dht, or @bsv/sdk can silently
# change handshake/gossip behavior and break interop with the canonical fleet or Teranode.
#
# Run before upgrading. Exit: 0 = no major drift, 1 = a major bump is available.
#
set -euo pipefail
cd "$(dirname "$0")/.."

# Critical, wire/consensus-affecting deps (fed-mesh bridge):
#   libp2p stack  — peer transport, gossipsub, kad-dht, peer discovery (Teranode + future mesh)
#   @bsv/sdk      — handshake signatures (signHash/verifyHash) + tx parsing
#   ws            — federation peer WebSocket transport
#   eventsource / reconnecting-eventsource — SSE consumers (junglebus/bridge adapters on run-db side)
CRITICAL="libp2p @libp2p/tcp @libp2p/kad-dht @libp2p/pubsub-peer-discovery @libp2p/identify @libp2p/ping @libp2p/crypto @chainsafe/libp2p-noise @chainsafe/libp2p-yamux @chainsafe/libp2p-gossipsub @multiformats/multiaddr @bsv/sdk ws eventsource reconnecting-eventsource"

echo "Checking critical dependency drift (mesh / Teranode wire-affecting)…"
OUT=$(npm outdated --json 2>/dev/null || true)

printf '%s' "$OUT" | node -e '
const crit = process.argv[1].split(" ")
let out = {}; try { out = JSON.parse(require("fs").readFileSync(0, "utf8")) } catch {}
let flagged = 0, major = 0
for (const name of crit) {
  const e = out[name]; if (!e) continue
  const cur = e.current || "?", lat = e.latest || "?"
  if (cur === lat) continue
  const isMajor = cur !== "?" && lat !== "?" && cur.split(".")[0] !== lat.split(".")[0]
  flagged++; if (isMajor) major++
  console.log(`  ${isMajor ? "🔴 MAJOR" : "🟡 minor"} ${name}: ${cur} → ${lat}`)
}
if (!flagged) console.log("  ✅ all critical deps current")
else console.log(`\n  ${flagged} drifted (${major} major). Major libp2p/gossipsub/kad-dht/@bsv/sdk bumps can change wire behavior — re-run the test suite + a live handshake/Teranode check before upgrading.`)
process.exit(major > 0 ? 1 : 0)
' "$CRITICAL"
