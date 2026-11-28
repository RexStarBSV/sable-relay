import { PeerManager } from '../../lib/peer-manager.js'

// Test double for a PeerManager whose connections have already finished the crypto handshake
// (the handshake itself lives in cli.js and in PeerManager's inbound path). Connections are marked
// authenticated (a header voice) and accepted (the message gate) so peer:message is emitted, as it
// is for a live, handshaken peer.
export class PeerManager_ extends PeerManager {
  _attachPeerEvents (conn) {
    conn.authenticated = true
    conn.accepted = true
    super._attachPeerEvents(conn)
  }
}
