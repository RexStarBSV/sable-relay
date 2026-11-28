import { EventEmitter } from 'node:events'
import { resolveDnsaddr, normalizeDnsaddrDomain, DEFAULT_MAINNET_DNSADDR, DNSADDR_REFRESH_MS } from './teranode-dnsaddr.js'
import { TeranodePeerStore, pickFillTargets, parseMultiaddr, isPublicMultiaddr, asnLabel } from './teranode-peerstore.js'

// ---------------------------------------------------------------------------
// Topic names — matches Go reference client (go-teranode-p2p-client/topics.go)
// Built inline so the bridge works without our upstream PRs being merged.
// ---------------------------------------------------------------------------

const PROTOCOL_PREFIX = 'teranode/bitcoin/1.0.0'

const NETWORK_LABELS = {
  main: 'mainnet', mainnet: 'mainnet',
  test: 'testnet', testnet: 'testnet',
  stn: 'stn', teratestnet: 'teratestnet'
}

function topicName (network, topic) {
  const label = NETWORK_LABELS[network] || network
  return `${PROTOCOL_PREFIX}/${label}-${topic}`
}

// ---------------------------------------------------------------------------
// Two-layer message decoder
// ---------------------------------------------------------------------------
// Teranode gossip messages use a two-layer JSON format:
//   Layer 1 (envelope): { "name": "<sender>", "data": "<base64 inner JSON>" }
//   Layer 2 (payload):  topic-specific JSON (block, subtree, rejected-tx, node_status)
//
// Libp2p also sends 89-byte protobuf discovery probes on every topic —
// these are not application messages and should be silently dropped.
// ---------------------------------------------------------------------------

const decoder = new TextDecoder()

function decodeGossipMessage (data) {
  if (!(data instanceof Uint8Array)) return data
  const text = decoder.decode(data)
  const envelope = JSON.parse(text) // throws on discovery probes (binary, not JSON)
  if (!envelope.data || !envelope.name) return envelope

  // Decode base64 inner payload
  const innerBytes = Buffer.from(envelope.data, 'base64')
  const payload = JSON.parse(innerBytes.toString())

  return { sender: envelope.name, payload }
}

function tryDecodeGossipMessage (data) {
  try { return decodeGossipMessage(data) } catch { return null }
}

// ---------------------------------------------------------------------------
// Fee rate conversion: Teranode node_status.min_mining_tx_fee is in BSV/byte.
//   1e-6 BSV/byte × 1e8 sat/BSV = 100 sat/byte (confirmed SA100 floor, 2026-06-21)
// Sanity clamp: 0.5–5000 sat/byte (rejects noise/test values outside this range).
// ---------------------------------------------------------------------------
function bsvPerByteToSatPerByte (bsvPerByte) {
  const satPerByte = bsvPerByte * 1e8
  if (satPerByte < 0.5 || satPerByte > 5000) return null
  return satPerByte
}

// ---------------------------------------------------------------------------
// Static mainnet peers — IP addresses used directly to bypass bsvb.tech DNS
// failures. Confirmed live (DNS + TCP 9905 open) as of 2026-06-21.
// See TERANODE-CONNECTIVITY.md for full peer status table.
//
// Teranode mainnet nodes do NOT use PSK. The @bsv/teranode-listener
// package applies preSharedKey() — incorrect. This file uses libp2p directly.
// ---------------------------------------------------------------------------
const MAINNET_STATIC_PEERS = [
  '/ip4/57.129.59.69/tcp/9905/p2p/12D3KooWAdBeSVue71DTmfMEKyBG2s1hg91zJnze85rt2uKCZWbW', // bsva-ovh-teranode-eu-1 ✅ OPEN (verified 2026-06-25; the id of the live link)
  '/ip4/3.237.69.156/tcp/9905/p2p/12D3KooWPJAHHaNy5BsViK1B5iTQmz5cLaUheAKEuNkHqMbwZ8jd', // teranode-mainnet-us-01.bsvb.tech — TCP filtered as of 2026-06-25; peer ID confirmed from @bsv/teranode-listener; kept for auto-reconnect when port reopens
  // The three other BSVA bootstrap nodes. Peer ids copied from the /dnsaddr TXT records read on
  // 2026-11-24 (mainnet.bootstrap.teranode.bsvb.tech); TCP 9905 was open on each, but the libp2p
  // handshake was NOT verified, so these ids are UNVERIFIED. libp2p checks the id when it connects, so a
  // wrong one fails loudly (see lastDialErrors in /status). Runtime /dnsaddr resolution replaces them when DNS works.
  '/ip4/57.129.36.247/tcp/9905/p2p/12D3KooWMiqwM9EeaXdFYsuJfyteiovh2jZnKiJTkq7raYGrccwj', // bsva-ovh-teranode-eu-2 (id unverified)
  '/ip4/141.94.249.70/tcp/9905/p2p/12D3KooWH5288LzNShzfZGJFb5beu4LPvBZAJdzswt2BMqLeHETc', // bsva-ovh-teranode-eu-4 (id unverified)
  '/ip4/13.38.176.209/tcp/9905/p2p/12D3KooW9z2JRV37TqsmU8sDQcSQDZGSgtPpvWUmVegYxYvXfW9H', // teranode-eks-mainnet-eu-1-p2p (id unverified)
]

/**
 * Options for the Kademlia DHT service. The protocol id is NOT overridden by default: upstream
 * Teranode uses the library default (/ipfs/kad/1.0.0), so a custom id such as /teranode/kad/1.0.0
 * is never answered. Set teranode.dhtProtocol to use a specific one.
 * @param {string|null|undefined} dhtProtocol
 */
export function dhtOptions (dhtProtocol) {
  return {
    ...(typeof dhtProtocol === 'string' && dhtProtocol ? { protocol: dhtProtocol } : {}),
    clientMode: true,
    validators: {},
    selectors: {}
  }
}

const NODE_TABLE_MAX = 100
const NODE_LIST_MAX = 50 // rows exposed in /status; keeps the entry well under the mesh-summary size cut
const NODE_TABLE_TTL_MS = 10 * 60 * 1000
const NODE_ID_MAX = 64
const NODE_LABEL_MAX = 48
const NODE_ENUM_MAX = 24

/** A string capped to max chars with control characters removed; null if not a non-empty string. */
function capStr (v, max) {
  if (typeof v !== 'string') return null
  const t = v.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, max)
  return t === '' ? null : t
}

/**
 * TeranodeClient — subscribes to Teranode's libp2p gossip network.
 *
 * Pipe #4: block announcements + tx rejections directly from miners.
 *
 * Emits:
 *   'block'        — { data: { sender, payload } } (payload: Height, Hash, Header, Coinbase)
 *   'subtree'      — { data: { sender, payload } }
 *   'rejected_tx'  — { data: { sender, payload } } (payload: TxID, Reason)
 *   'status'       — { data: { sender, payload } } (payload: best_height, miner_name, min_mining_tx_fee, ...)
 *   'connected'    — { peerCount }
 *   'disconnected' — { peerCount }
 */
export class TeranodeClient extends EventEmitter {
  constructor (opts = {}) {
    super()
    this._node = null
    this._peerCount = 0
    this._seenPeerIds = new Set() // unique peer ids seen connecting (bounded)
    this._peerEvents = 0          // every peer:connect event, reconnects included
    this._blockCount = 0
    this._subtreeCount = 0
    this._rejectedCount = 0
    this._statusCount = 0
    this._connected = false
    this._startTime = null
    this._lastBlock = null
    this._lastStatus = null
    this._lastMinerFeeRate = null  // sat/byte from node_status.min_mining_tx_fee
    this._recentMiners = new Map() // miner_name → { height, lastSeen }; capped at 20 entries
    this._nodeTable = new Map()    // peer_id → compact node record; capped at NODE_TABLE_MAX, expires after NODE_TABLE_TTL_MS
    this._network = opts.network || 'main'
    this._enabled = opts.enabled !== false
    // Configurable seeds + DHT bootstrap (env/config), merged with built-in known-good.
    // Lets operators add verified Teranode peers without code changes (seed refresh).
    this._extraStaticPeers = Array.isArray(opts.staticPeers) ? opts.staticPeers : []
    this._dhtBootstrap = Array.isArray(opts.dhtBootstrap) ? opts.dhtBootstrap : []
    this._minPeers = opts.minPeers ?? 2  // multi-miner floor — re-bootstrap below this
    this._targetPeers = Math.min(Math.max(Number.isInteger(opts.targetPeers) ? opts.targetPeers : 4, 1), 8)
    this._dhtProtocol = opts.dhtProtocol
    // /dnsaddr domains resolved at runtime. Default: the BSVA mainnet name on mainnet. false or [] turns it off.
    const net0 = opts.network || 'main'
    const dd = opts.dnsaddr === undefined ? ((net0 === 'main' || net0 === 'mainnet') ? [DEFAULT_MAINNET_DNSADDR] : []) : opts.dnsaddr
    this._dnsaddrDomains = (Array.isArray(dd) ? dd : (typeof dd === 'string' ? [dd] : [])).map(normalizeDnsaddrDomain).filter(Boolean)
    this._resolveTxt = opts.resolveTxt || null
    this._now = opts.now || Date.now
    this._dnsAddrs = []
    this._dnsStatus = { domains: this._dnsaddrDomains, lastAttemptAt: null, lastResolvedAt: null, lastError: null, records: 0 }
    this._peerStore = new TeranodePeerStore(opts.peerstorePath || null, { now: this._now })
    this._peerStore.load()
    this._pool = new Map()        // discovered peers: peerId -> addr (bounded)
    this._dialErrors = new Map()  // bootstrap/fill addr -> { error, at, count, lastLogged }
    this._reconnects = 0
    this._bootstrapAddrs = this._buildBootstrap()
    this._multiaddr = null
  }

  /** dnsaddr results, then built-in and configured addresses, one entry per address (and per peer id for built-ins). */
  _buildBootstrap () {
    const net = this._network
    const builtin = (net === 'main' || net === 'mainnet') ? MAINNET_STATIC_PEERS : []
    const dnsIds = new Set(this._dnsAddrs.map(a => a.peerId))
    const builtinKept = builtin.filter(a => !dnsIds.has(parseMultiaddr(a)?.peerId))
    return [...new Set([...this._dnsAddrs.map(a => a.addr), ...builtinKept, ...this._extraStaticPeers, ...this._dhtBootstrap])]
  }

  /** Resolve the /dnsaddr names (at most every 30 minutes unless forced). Keeps the old result on failure. */
  async _refreshDnsaddr (force = false) {
    if (this._dnsaddrDomains.length === 0) return
    const now = this._now()
    if (!force && this._dnsStatus.lastAttemptAt !== null && now - this._dnsStatus.lastAttemptAt < DNSADDR_REFRESH_MS) return
    this._dnsStatus.lastAttemptAt = now
    const found = []
    let lastError = null
    for (const d of this._dnsaddrDomains) {
      try {
        found.push(...await resolveDnsaddr(d, this._resolveTxt ? { resolveTxt: this._resolveTxt } : {}))
      } catch (e) {
        lastError = `${d}: ${e.code || e.message}`
      }
    }
    this._dnsStatus.lastError = lastError
    if (found.length > 0) {
      const seen = new Set()
      this._dnsAddrs = found.filter(a => !seen.has(a.addr) && seen.add(a.addr))
      this._dnsStatus.lastResolvedAt = now
      this._dnsStatus.records = this._dnsAddrs.length
      this._bootstrapAddrs = this._buildBootstrap()
    }
  }

  /** Dial one address; remember the error per address (logged at most every 10 minutes per address). */
  async _dialAddr (addr) {
    try {
      await this._node.dial(this._multiaddr(addr))
      this._dialErrors.delete(addr)
      return true
    } catch (err) {
      const now = this._now()
      const prev = this._dialErrors.get(addr)
      const entry = { error: String(err?.message || err).slice(0, 200), at: now, count: (prev?.count || 0) + 1, lastLogged: prev?.lastLogged || 0 }
      if (now - entry.lastLogged > 10 * 60 * 1000) {
        entry.lastLogged = now
        console.log(`Teranode P2P: dial failed ${addr.slice(0, 60)}... — ${entry.error}`)
      }
      this._dialErrors.set(addr, entry)
      if (this._dialErrors.size > 100) this._dialErrors.delete(this._dialErrors.keys().next().value)
      return false
    }
  }

  _connectedAddrs () {
    if (!this._node) return []
    return this._node.getPeers().flatMap(p => {
      try { return this._node.getConnections(p).map(c => c.remoteAddr.toString()) } catch { return [] }
    })
  }

  /** A peer connected: count it once as unique, remember its public address. */
  _onPeerConnect (peerIdStr) {
    this._peerEvents++
    if (this._seenPeerIds.size < 5000) this._seenPeerIds.add(peerIdStr)
    try {
      const conns = this._node ? this._node.getConnections(peerIdStr) : []
      const addr = conns[0]?.remoteAddr?.toString()
      if (addr && this._peerStore.record(peerIdStr, addr)) this._peerStore.saveSoon()
    } catch {}
  }

  /** A peer was discovered (pubsub / DHT): keep a public tcp address for filling later. */
  _onPeerDiscovery (peerIdStr, multiaddrs) {
    for (const m of multiaddrs || []) {
      const addr = String(m)
      if (!addr.includes('/tcp/') || !isPublicMultiaddr(addr)) continue
      this._pool.set(peerIdStr, addr.includes('/p2p/') ? addr : `${addr}/p2p/${peerIdStr}`)
      if (this._pool.size > 200) this._pool.delete(this._pool.keys().next().value)
      break
    }
  }

  /** Fill towards targetPeers from persisted and discovered peers, preferring a provider we do not hold yet. */
  async _fillPeers () {
    if (!this._node || !this._multiaddr) return
    const target = Math.max(this._targetPeers, this._minPeers)
    const candidates = [
      ...this._peerStore.list().map(p => ({ peerId: p.peerId, addr: p.addr })),
      ...[...this._pool.entries()].reverse().map(([peerId, addr]) => ({ peerId, addr }))
    ]
    const now = this._now()
    const picks = pickFillTargets({
      candidates,
      connectedAddrs: this._connectedAddrs(),
      connectedPeerIds: new Set(this._node.getPeers().map(p => p.toString())),
      targetPeers: target,
      skip: (addr) => { const e = this._dialErrors.get(addr); return !!e && now - e.at < 5 * 60 * 1000 }
    })
    for (const pick of picks) await this._dialAddr(pick.addr)
  }

  /** One maintenance cycle (every 15 s). */
  async _tick () {
    if (!this._node) return
    const count = this._node.getPeers().length
    const changed = count !== this._peerCount
    this._peerCount = count
    this._connected = count > 0

    if (changed) {
      if (count > 0) {
        this.emit('connected', { peerCount: count })
        console.log(`Teranode P2P: ${count} peers connected`)
      } else {
        this.emit('disconnected', { peerCount: 0 })
        console.log('Teranode P2P: no peers')
      }
    }

    // Below the floor (e.g. every entry peer down): re-bootstrap, then fill from persisted and
    // discovered peers. Between the floor and the target: only fill.
    if (count < this._minPeers) {
      this._reconnects++
      await this._dialBootstrap()
      await this._fillPeers()
    } else if (count < this._targetPeers) {
      await this._fillPeers()
    }
  }

  /** Re-dial any bootstrap/entry peers (dnsaddr results, static seeds, DHT bootstrap) not currently connected. */
  async _dialBootstrap () {
    if (!this._node || !this._multiaddr) return
    await this._refreshDnsaddr()
    const connectedAddrs = new Set(this._connectedAddrs())
    for (const addr of this._bootstrapAddrs) {
      if (connectedAddrs.has(addr)) continue
      if (await this._dialAddr(addr)) console.log('Teranode P2P: re-dialed bootstrap peer')
    }
  }

  /** Current miner fee floor in sat/byte, or null if no data yet. */
  getMinerFeeRate () {
    return this._lastMinerFeeRate
  }

  /**
   * Connect to Teranode gossip network using libp2p directly (no PSK).
   * Enables Kademlia DHT in client mode to discover peers beyond the
   * initial static list. Dynamic imports so bridge starts even if packages
   * aren't installed.
   */
  async connect () {
    if (!this._enabled) {
      console.log('Teranode P2P: disabled in config')
      return
    }

    try {
      const [
        { createLibp2p },
        { tcp },
        { noise },
        { yamux },
        { gossipsub },
        { pubsubPeerDiscovery },
        { identify },
        { ping },
        { generateKeyPair },
        { multiaddr },
        { kadDHT, removePrivateAddressesMapper },
      ] = await Promise.all([
        import('libp2p'),
        import('@libp2p/tcp'),
        import('@chainsafe/libp2p-noise'),
        import('@chainsafe/libp2p-yamux'),
        import('@chainsafe/libp2p-gossipsub'),
        import('@libp2p/pubsub-peer-discovery'),
        import('@libp2p/identify'),
        import('@libp2p/ping'),
        import('@libp2p/crypto/keys'),
        import('@multiformats/multiaddr'),
        import('@libp2p/kad-dht'),
      ])

      this._startTime = Date.now()
      const net = this._network

      const topics = [
        topicName(net, 'block'),
        topicName(net, 'subtree'),
        topicName(net, 'rejected-tx'),
        topicName(net, 'node_status'),
      ]

      const privateKey = await generateKeyPair('Ed25519')

      this._node = await createLibp2p({
        privateKey,
        addresses: { listen: ['/ip4/0.0.0.0/tcp/0'] }, // OS-assigned port; outbound only
        transports: [tcp()],
        connectionEncrypters: [noise()],
        streamMuxers: [yamux()],
        // NO connectionProtector — Teranode mainnet nodes do not use PSK
        peerDiscovery: [
          pubsubPeerDiscovery({ topics, interval: 10000 }),
        ],
        services: {
          // Kademlia DHT in client mode — discovers additional Teranode peers
          // beyond the static list. Static peer serves as DHT bootstrap entry point.
          // clientMode=true: we query DHT but don't serve as a routing server
          // (avoids needing inbound connections / public IP).
          dht: kadDHT({
            ...dhtOptions(this._dhtProtocol),
            // Skip RFC-1918/loopback peers — unroutable from the internet,
            // keeping them in the routing table just wastes crawl bandwidth.
            addressFilter: removePrivateAddressesMapper,
          }),
          pubsub: gossipsub({
            allowPublishToZeroTopicPeers: true,
            emitSelf: false,
            fallbackToFloodsub: true,
            floodPublish: true,
            doPX: true,
          }),
          identify: identify(),
          ping: ping(),
        },
      })

      await this._node.start()
      console.log(`Teranode P2P: node started — peerId=${this._node.peerId.toString().slice(0, 20)}...`)

      // Track new peer connections (DHT discovery or GossipSub PX)
      this._node.addEventListener('peer:connect', (evt) => {
        const full = evt.detail.toString()
        this._onPeerConnect(full)
        console.log(`Teranode P2P: peer connected ${full.slice(0, 20)}... (unique seen: ${this._seenPeerIds.size}, events: ${this._peerEvents})`)
      })
      this._node.addEventListener('peer:discovery', (evt) => {
        try { this._onPeerDiscovery(evt.detail.id.toString(), (evt.detail.multiaddrs || []).map(String)) } catch {}
      })

      // Subscribe to all topics before dialing — avoid missing early messages
      for (const topic of topics) {
        this._node.services.pubsub.subscribe(topic)
      }

      // Wire gossip message handler
      this._node.services.pubsub.addEventListener('message', (evt) => {
        const { topic, data, from } = evt.detail
        const msg = tryDecodeGossipMessage(data)
        if (!msg) return // discovery probe or malformed

        const fromStr = typeof from === 'string' ? from : from?.toString?.() ?? ''

        if (topic === topicName(net, 'block')) {
          this._connected = true
          this._blockCount++
          this._lastBlock = msg
          this.noteNode(msg.payload?.PeerID || msg.payload?.peer_id, { clientName: msg.payload?.ClientName, height: msg.payload?.Height, block: true })
          this.emit('block', { data: msg, from: fromStr })
          const height = msg.payload?.Height || ''
          const sender = msg.sender || fromStr.slice(0, 16)
          console.log(`Teranode: block ${height} from ${sender}`)

        } else if (topic === topicName(net, 'subtree')) {
          this._connected = true
          this._subtreeCount++
          this.emit('subtree', { data: msg, from: fromStr })

        } else if (topic === topicName(net, 'rejected-tx')) {
          this._rejectedCount++
          this.emit('rejected_tx', { data: msg, from: fromStr })
          const reason = msg.payload?.Reason || ''
          const txid = msg.payload?.TxID || ''
          if (reason) console.log(`Teranode: rejected ${txid.slice(0, 16)}... — ${reason}`)

        } else if (topic === topicName(net, 'node_status')) {
          this._connected = true
          this._statusCount++
          this._lastStatus = msg

          // Extract miner fee floor (BSV/byte → sat/byte)
          const rawFee = msg.payload?.min_mining_tx_fee
          if (typeof rawFee === 'number' && rawFee > 0) {
            const satPerByte = bsvPerByteToSatPerByte(rawFee)
            if (satPerByte !== null) this._lastMinerFeeRate = satPerByte
          }

          // Track recent miners for topology display (cap at 20, evict oldest)
          const minerName = msg.payload?.miner_name || msg.sender || null
          if (minerName) {
            this._recentMiners.set(minerName, {
              height: msg.payload?.best_height || null,
              lastSeen: Date.now(),
              fsmState: msg.payload?.fsm_state || null,
            })
            if (this._recentMiners.size > 20) {
              const oldest = [...this._recentMiners.entries()].sort((a, b) => a[1].lastSeen - b[1].lastSeen)[0][0]
              this._recentMiners.delete(oldest)
            }
          }

          this.noteNode(msg.payload?.peer_id, {
            clientName: msg.payload?.client_name,
            minerName: msg.payload?.miner_name,
            listenMode: msg.payload?.listen_mode,
            fsmState: msg.payload?.fsm_state,
            height: msg.payload?.best_height,
            version: msg.payload?.version
          })
          this.emit('status', { data: msg, from: fromStr })
          const miner = msg.payload?.miner_name || msg.sender || fromStr.slice(0, 16)
          const height = msg.payload?.best_height || ''
          console.log(`Teranode: ${miner} height ${height}`)
        }
      })

      // Bootstrap/entry peers: dnsaddr results ∪ built-in known-good ∪ configured static seeds ∪ DHT
      // bootstrap (dedup). These are dial targets AND DHT entry points. The /dnsaddr name is resolved now
      // and again at most every 30 minutes, so peer addresses and ids follow the operator's DNS.
      this._multiaddr = multiaddr
      await this._refreshDnsaddr(true)
      this._bootstrapAddrs = this._buildBootstrap()
      const dnsNote = this._dnsaddrDomains.length ? `, dnsaddr ${this._dnsStatus.records} record(s)${this._dnsStatus.lastError ? ' (' + this._dnsStatus.lastError + ')' : ''}` : ''
      console.log(`Teranode P2P: ${this._bootstrapAddrs.length} bootstrap/entry peer(s), minPeers=${this._minPeers}, targetPeers=${this._targetPeers}${dnsNote}`)
      for (const addr of this._bootstrapAddrs) {
        if (await this._dialAddr(addr)) console.log(`Teranode P2P: connected to ${addr.slice(0, 50)}...`)
      }
      // Persisted good peers from earlier runs, when the bootstrap list left us short.
      if (this._node.getPeers().length < this._targetPeers) await this._fillPeers()

      // Poll peer count every 15s; re-bootstrap when below the multi-miner floor.
      this._peerTimer = setInterval(() => { this._tick().catch(() => {}) }, 15000)

      // Re-dial disconnected bootstrap/entry peers every 60s (DHT handles the rest)
      this._redialTimer = setInterval(() => { this._dialBootstrap() }, 60000)

      console.log('Teranode P2P: connecting to miner gossip network...')
    } catch (err) {
      console.log(`Teranode P2P: failed to start — ${err.message}`)
      this._enabled = false
    }
  }

  /** Disconnect and clean up all timers and the libp2p node. */
  async disconnect () {
    if (this._peerTimer) { clearInterval(this._peerTimer); this._peerTimer = null }
    if (this._redialTimer) { clearInterval(this._redialTimer); this._redialTimer = null }
    if (this._node) {
      try { await this._node.stop() } catch {}
      this._node = null
    }
    this._peerStore.flush()
    this._connected = false
    this._peerCount = 0
  }

  /**
   * Record one gossip-announced node by peer_id. Every field is attacker-chosen (anyone on the gossip
   * network can publish a node_status), so strings are length-capped and numbers coerced; the table is
   * capped and the oldest entry is evicted. Nothing here is verified.
   * @param {unknown} peerId
   * @param {{clientName?:unknown,minerName?:unknown,listenMode?:unknown,fsmState?:unknown,height?:unknown,version?:unknown,block?:boolean}} f
   */
  noteNode (peerId, f = {}) {
    const id = capStr(peerId, NODE_ID_MAX)
    if (!id) return
    const now = Date.now()
    const prev = this._nodeTable.get(id)
    if (!prev && this._nodeTable.size >= NODE_TABLE_MAX) {
      for (const [k, v] of this._nodeTable) if (now - v.lastSeen >= NODE_TABLE_TTL_MS) this._nodeTable.delete(k)
      if (this._nodeTable.size >= NODE_TABLE_MAX) {
        const oldest = [...this._nodeTable.entries()].sort((a, b) => a[1].lastSeen - b[1].lastSeen)[0][0]
        this._nodeTable.delete(oldest)
      }
    }
    const h = Number(f.height)
    const rec = prev || { peerId: id, clientName: null, minerName: null, listenMode: null, fsmState: null, height: null, version: null, blocks: 0, lastSeen: now }
    rec.clientName = capStr(f.clientName, NODE_LABEL_MAX) ?? rec.clientName
    rec.minerName = capStr(f.minerName, NODE_LABEL_MAX) ?? rec.minerName
    rec.listenMode = capStr(f.listenMode, NODE_ENUM_MAX) ?? rec.listenMode
    rec.fsmState = capStr(f.fsmState, NODE_ENUM_MAX) ?? rec.fsmState
    rec.version = capStr(f.version, NODE_ENUM_MAX) ?? rec.version
    if (Number.isFinite(h) && h >= 0) rec.height = Math.floor(h)
    if (f.block) rec.blocks++
    rec.lastSeen = now
    this._nodeTable.set(id, rec)
  }

  /** Compact, expiry-filtered node list, newest first (at most NODE_LIST_MAX rows). */
  getNodes () {
    const now = Date.now()
    return [...this._nodeTable.values()]
      .filter(v => now - v.lastSeen < NODE_TABLE_TTL_MS)
      .sort((a, b) => b.lastSeen - a.lastSeen)
      .slice(0, NODE_LIST_MAX)
      .map(v => ({ ...v }))
  }

  /** Status snapshot for the /status endpoint. */
  getStatus () {
    const now = Date.now()
    const recentMiners = [...this._recentMiners.entries()]
      .filter(([, v]) => now - v.lastSeen < 5 * 60 * 1000) // drop miners silent >5 min
      .sort((a, b) => b[1].lastSeen - a[1].lastSeen)
      .map(([name, v]) => ({ name, height: v.height, fsmState: v.fsmState, lastSeen: v.lastSeen }))
    return {
      enabled: this._enabled,
      connected: this._connected,
      peers: this._peerCount,
      discoveredPeers: this._seenPeerIds.size, // unique peer ids (was a count of every connect event, see peerEvents)
      peerEvents: this._peerEvents,
      feeRateSatPerByte: this._lastMinerFeeRate,
      blocks: this._blockCount,
      subtrees: this._subtreeCount,
      rejected: this._rejectedCount,
      statusUpdates: this._statusCount,
      lastBlock: this._lastBlock,
      lastStatus: this._lastStatus,
      recentMiners,
      nodes: this.getNodes(),
      reconnects: this._reconnects,
      minPeers: this._minPeers,
      targetPeers: this._targetPeers,
      dnsaddr: { ...this._dnsStatus },
      peerstoreSize: this._peerStore.size,
      // Last dial error per bootstrap/fill address: tells a peer id mismatch from a refusal. Remote peer addresses only.
      lastDialErrors: [...this._dialErrors.entries()].map(([addr, e]) => ({ addr, error: e.error, at: e.at, count: e.count })),
      bootstrapPeers: this._bootstrapAddrs.length,
      bootstrapAddrs: this._bootstrapAddrs,
      // connectedPeerAddrs: multiaddresses of currently-connected peers from the libp2p routing
      // table. Use these to discover and add new MAINNET_STATIC_PEERS when a peer is stable.
      connectedPeerAddrs: this._node
        ? this._node.getPeers().flatMap(p => {
            try {
              return this._node.getConnections(p).map(c => c.remoteAddr.toString())
            } catch { return [] }
          })
        : [],
      // Connected peers with a hosting-provider label (public peers only).
      connectedPeers: this._connectedAddrs().filter(isPublicMultiaddr).map(addr => ({ addr, asn: asnLabel(addr) })),
      uptime: this._startTime ? Math.floor((Date.now() - this._startTime) / 1000) : 0
    }
  }
}
