#!/usr/bin/env node
// Check that this bridge's advertised endpoints lead to this bridge.
// Same as: relay-bridge check-endpoint [ws://url ...]
// Run from anywhere:  node scripts/check-endpoint.mjs [ws://url ...]
process.argv.splice(2, 0, 'check-endpoint')
await import('../packages/bridge/cli.js')
