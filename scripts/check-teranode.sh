#!/usr/bin/env bash
#
# check-teranode.sh — flag new canonical Teranode releases. We connect to the live Teranode
# mesh via libp2p; a node or protocol bump can change gossip topics, the DHT
# protocol id, or the PSK stance, any of which affects packages/bridge/lib/teranode-client.js.
#
# Pinned version lives in .teranode-pinned (repo root). Usage: bash scripts/check-teranode.sh [pinned]
# Exit: 0 = current, 1 = newer release available (review), 2 = fetch error.
#
set -euo pipefail
cd "$(dirname "$0")/.."

REPO="${TERANODE_REPO:-bsv-blockchain/teranode}"
PINNED="${1:-$(cat .teranode-pinned 2>/dev/null || echo v0.15.1)}"

echo "Checking ${REPO} latest release vs pinned ${PINNED}…"
api () { curl -sf -H 'Accept: application/vnd.github+json' "$1" 2>/dev/null || true; }

LATEST=$(api "https://api.github.com/repos/${REPO}/releases/latest" | grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"([^"]+)"$/\1/')
[ -z "${LATEST:-}" ] && LATEST=$(api "https://api.github.com/repos/${REPO}/tags" | grep -oE '"name"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*"([^"]+)"$/\1/')

if [ -z "${LATEST:-}" ]; then
  echo "❌ Could not fetch Teranode releases (network, rate-limit, or repo moved). Set TERANODE_REPO to override."
  exit 2
fi

if [ "$LATEST" = "$PINNED" ]; then
  echo "✅ Pinned Teranode ${PINNED} is the latest release."
  exit 0
fi

echo "⚠️  New Teranode release: ${LATEST} (pinned: ${PINNED})."
echo "    Review for wire-affecting changes in teranode-client.js before bumping:"
echo "      - gossip topic prefix   'teranode/bitcoin/1.0.0'  (PROTOCOL_PREFIX)"
echo "      - kad-dht protocol id   '/teranode/kad/1.0.0'"
echo " - PSK stance (we run WITHOUT PSK — ; re-confirm mainnet nodes still don't use it)"
echo "      - node_status fields    (min_mining_tx_fee, miner_name, best_height)"
echo "    If unchanged: echo '${LATEST}' > .teranode-pinned. If changed: update teranode-client.js + TERANODE-CONNECTIVITY.md."
exit 1
