#!/usr/bin/env bash
#
# live-test.sh — evening live verification for BOTH forks (fed-mesh bridge + run-db).
# Automatable parts run now; the live-service smoke runs only if the bridge is up on :9333.
# Run from anywhere: bash ~/relay-federation-fork/scripts/live-test.sh
#
set -uo pipefail
FED="$HOME/relay-federation-fork"
RUNDB="$HOME/relay-run-db"
pass=0; fail=0
ok () { echo "  ✓ $1"; pass=$((pass + 1)); }
no () { echo "  ✗ $1"; fail=$((fail + 1)); }

echo "== Fed-mesh fork (tests + version checks) =="
if ( cd "$FED/packages/bridge" && node --import ./crypto-polyfill.js --test test/*.test.js >/tmp/fed-test.log 2>&1 ); then
  ok "bridge suite green ($(grep -c '^ok ' /tmp/fed-test.log) assertions)"
else
  no "bridge suite FAILED — see /tmp/fed-test.log"
fi
echo "  -- version checks --"
( cd "$FED" && bash scripts/check-upstream.sh ) | sed 's/^/    /'
( cd "$FED" && bash scripts/check-teranode.sh ) | sed 's/^/    /'
( cd "$FED" && bash scripts/check-deps.sh ) | sed 's/^/    /'

echo "== Live bridge service (if running on :9333) =="
if curl -sf http://127.0.0.1:9333/status >/dev/null 2>&1; then
  ok "/status reachable"
  curl -sf http://127.0.0.1:9333/topology >/dev/null 2>&1 && ok "/topology" || no "/topology missing — redeploy needed (DEPLOY-TODO.md)"
  curl -sf http://127.0.0.1:9333/fee-rate >/dev/null 2>&1 && ok "/fee-rate" || no "/fee-rate"
  if curl -sf http://127.0.0.1:9333/topology 2>/dev/null | grep -q '"protocolVersion":"1.1"'; then
    ok "a peer negotiated v1.1 (PEX active)"
  else
    echo "    (no v1.1 peer yet — fleet may be all-canonical; not a failure)"
  fi
  echo "    Teranode: $(curl -sf http://127.0.0.1:9333/topology 2>/dev/null | grep -oE '"teranode":\{[^}]*\}' | head -c 200)"
else
  echo "    bridge not running on :9333 — start it (see DEPLOY-TODO.md), then re-run for the live smoke."
fi

echo "== run-db fork =="
if [ -d "$RUNDB" ]; then
  if ( cd "$RUNDB" && node --check src/database.js && node --check src/worker.js && node --check src/bridge.js ) 2>/dev/null; then
    ok "run-db syntax (database/worker/bridge)"
  else
    no "run-db syntax"
  fi
  if [ ! -d "$RUNDB/node_modules/better-sqlite3" ]; then
    no "run-db deps NOT installed — run:  (cd $RUNDB && npm install)  before any live test"
  elif ( cd "$RUNDB" && node -e "
    const D = require('./src/database.js')
    const log = { info(){}, debug(){}, warn(){}, error(){} }
    const d = new D(':memory:', log); d.open()
    const v = d.db.pragma('user_version')[0].user_version
    const cols = d.db.prepare('PRAGMA table_info(jig)').all().map(c => c.name)
    d.close()
    if (v >= 9 && cols.includes('app') && cols.includes('encrypted') && cols.includes('origin')) { process.exit(0) }
    console.error('version=' + v + ' cols=' + cols.join(',')); process.exit(1)
  " 2>/tmp/rundb.log ); then
    ok "run-db migrates to v9 (app/encrypted/origin columns present)"
  else
    no "run-db v9 migration — see /tmp/rundb.log"
  fi
else
  echo "    run-db fork not found at $RUNDB"
fi

echo
echo "RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
