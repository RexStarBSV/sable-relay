#!/usr/bin/env node
/**
 * An ARC-shaped endpoint in front of a regtest node's JSON-RPC, for the step 18 run (loopback only).
 *   POST /v1/tx      body: BEEF, EF, raw tx bytes (application/octet-stream) or JSON {"rawTx": hex}
 *   GET  /v1/tx/<id> getrawtransaction <id> 1 (the node needs txindex=1)
 * Answers {"txid", "txStatus"}. Never maps a benign node answer to a refusal: an already-known or
 * already-mined transaction is SEEN_ON_NETWORK / MINED (the bridge treats REJECTED and
 * DOUBLE_SPEND_ATTEMPTED as final).
 *
 * Run (inside the same unshare -rn namespace as the node):
 *   RPC_URL=http://127.0.0.1:18332 RPC_USER=u RPC_PASS=p PORT=9090 node test/regtest/arc-shim.js
 * Options (env): SHIM_WEAK=1 answers the first POST of each txid with SENT_TO_NETWORK;
 *   SHIM_DEAD_TXIDS=a,b lists txids GET reports as DOUBLE_SPEND_ATTEMPTED when the node lacks them (a transaction posted here whose input is spent elsewhere is reported dead without listing).
 *   SHIM_RAW_460=1 answers HTTP 460 to a raw (non-BEEF, non-EF) body, as ARC does for a parent it never stored.
 */
import http from 'node:http'
import { Transaction } from '@bsv/sdk'

/** Map a node sendrawtransaction error message to an ARC txStatus. Pure. */
export function mapSendError (message) {
  const m = String(message || '')
  if (/already in block chain|already.*(mined|confirmed)/i.test(m)) return 'MINED'
  if (/txn-already-known|already-known|already in (the )?mempool|txn-already-in-mempool|already have transaction/i.test(m)) return 'SEEN_ON_NETWORK'
  if (/txn-mempool-conflict|missing.?inputs|inputs-spent|double.?spend|conflict/i.test(m)) return 'DOUBLE_SPEND_ATTEMPTED'
  return 'REJECTED'
}

/** Status of a transaction from getrawtransaction verbose output (null when unknown). */
export function statusFromVerbose (v) {
  if (!v) return null
  return v.confirmations > 0 || v.blockhash ? 'MINED' : 'SEEN_ON_NETWORK'
}

/**
 * Decode a POST body into { subject, parents } (hex strings in send order: unmined parents first).
 * @returns {{ kind: 'beef'|'ef'|'raw', hexes: Array<{txid:string,hex:string}> }}
 */
export function decodeBody (buf, contentType = '') {
  let bytes = buf
  if (/json/i.test(contentType) || (buf.length && buf[0] === 0x7b)) {
    const j = JSON.parse(buf.toString('utf8'))
    bytes = Buffer.from(String(j.rawTx || j.rawHex || ''), 'hex')
  }
  const head = bytes.subarray(0, 4).toString('hex')
  if (head === '0100beef' || head === '0200beef' || head === '01010101') {
    const tx = head === '01010101' ? Transaction.fromAtomicBEEF([...bytes]) : Transaction.fromBEEF([...bytes])
    const out = []
    const seen = new Set()
    const walk = (t) => {
      for (const i of t.inputs) {
        const src = i.sourceTransaction
        if (!src || src.merklePath) continue
        const id = src.id('hex')
        if (seen.has(id)) continue
        seen.add(id)
        walk(src)
        out.push({ txid: id, hex: src.toHex() })
      }
    }
    walk(tx)
    out.push({ txid: tx.id('hex'), hex: tx.toHex() })
    return { kind: 'beef', hexes: out }
  }
  // EF: the marker 0000000000EF follows the 4-byte version
  if (bytes.length > 10 && bytes.subarray(4, 10).toString('hex') === '0000000000ef') {
    const tx = Transaction.fromEF([...bytes])
    return { kind: 'ef', hexes: [{ txid: tx.id('hex'), hex: tx.toHex() }] }
  }
  const tx = Transaction.fromHex(bytes.toString('hex'))
  return { kind: 'raw', hexes: [{ txid: tx.id('hex'), hex: tx.toHex() }] }
}

/**
 * @param {{ rpc: (method:string, params:any[]) => Promise<any>, weak?: boolean, raw460?: boolean }} o
 *   rpc rejects with an Error whose message is the node's error text.
 */
export function createShim ({ rpc, weak = false, raw460 = false, deadTxids = new Set() }) {
  const weakSeen = new Set()
  const seenInputs = new Map() // txid -> [{ prevTxid, vout }] for every transaction posted here
  const verbose = async (txid) => { try { return await rpc('getrawtransaction', [txid, 1]) } catch { return null } }

  async function post (buf, contentType) {
    let d
    try { d = decodeBody(buf, contentType) } catch (e) { return { http: 463, body: { txStatus: 'REJECTED', detail: 'malformed: ' + e.message } } }
    if (d.kind === 'raw' && raw460) return { http: 460, body: { txStatus: 'REJECTED', detail: 'not in extended format' } }
    const subject = d.hexes[d.hexes.length - 1]
    let status = null
    for (const t of d.hexes) {
      try { seenInputs.set(t.txid, Transaction.fromHex(t.hex).inputs.map(i => ({ prevTxid: i.sourceTXID || i.sourceTransaction?.id('hex'), vout: i.sourceOutputIndex }))) } catch {}
      let st
      try { await rpc('sendrawtransaction', [t.hex]); st = 'SEEN_ON_NETWORK' } catch (e) {
        st = mapSendError(e && e.message)
        if (st === 'SEEN_ON_NETWORK' || st === 'MINED') st = statusFromVerbose(await verbose(t.txid)) || st
      }
      if (t === subject) status = st
    }
    if (weak && status === 'SEEN_ON_NETWORK' && !weakSeen.has(subject.txid)) { weakSeen.add(subject.txid); status = 'SENT_TO_NETWORK' }
    return { http: 200, body: { txid: subject.txid, txStatus: status } }
  }

  // Dead: the node does not have it and (listed in deadTxids, or an input of a transaction we saw is
  // gone from the UTXO set although its parent is on the node, i.e. spent by another transaction).
  async function provenDead (txid) {
    if (deadTxids.has(txid)) return true
    for (const i of seenInputs.get(txid) || []) {
      if (!i.prevTxid || !(await verbose(i.prevTxid))) continue
      let out = null
      try { out = await rpc('gettxout', [i.prevTxid, i.vout, true]) } catch { continue }
      if (out === null) return true
    }
    return false
  }

  async function get (txid) {
    const st = statusFromVerbose(await verbose(txid))
    if (st) return { http: 200, body: { txid, txStatus: st } }
    if (await provenDead(txid)) return { http: 200, body: { txid, txStatus: 'DOUBLE_SPEND_ATTEMPTED' } }
    return { http: 404, body: { detail: 'not found' } }
  }

  const server = http.createServer((req, res) => {
    const send = (r) => { res.writeHead(r.http, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(r.body)) }
    const m = req.url.match(/^\/v1\/tx\/([0-9a-f]{64})$/)
    if (req.method === 'GET' && m) { get(m[1]).then(send, (e) => send({ http: 500, body: { detail: e.message } })); return }
    if (req.method === 'POST' && req.url === '/v1/tx') {
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      req.on('end', () => post(Buffer.concat(chunks), req.headers['content-type'] || '').then(send, (e) => send({ http: 500, body: { detail: e.message } })))
      return
    }
    send({ http: 404, body: { detail: 'not found' } })
  })
  return { server, post, get }
}

/** JSON-RPC client for the node. */
export function rpcClient ({ url, user, pass }) {
  return async (method, params) => {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64') },
      body: JSON.stringify({ jsonrpc: '1.0', id: 'shim', method, params })
    })
    const j = await res.json().catch(() => null)
    if (!j || j.error) throw new Error((j && j.error && j.error.message) || `rpc ${method} failed (HTTP ${res.status})`)
    return j.result
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { RPC_URL, RPC_USER, RPC_PASS, PORT = '9090', SHIM_WEAK, SHIM_RAW_460, SHIM_DEAD_TXIDS } = process.env
  if (!RPC_URL || !/^http:\/\/(127\.0\.0\.1|localhost)[:/]/.test(RPC_URL)) { console.error('RPC_URL must be a loopback http URL'); process.exit(1) }
  const shim = createShim({ rpc: rpcClient({ url: RPC_URL, user: RPC_USER, pass: RPC_PASS }), weak: !!SHIM_WEAK, raw460: !!SHIM_RAW_460, deadTxids: new Set((SHIM_DEAD_TXIDS || '').split(',').filter(Boolean)) })
  shim.server.listen(Number(PORT), '127.0.0.1', () => console.log(`arc shim on 127.0.0.1:${PORT} -> ${RPC_URL}`))
}
