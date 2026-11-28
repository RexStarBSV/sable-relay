VPS front for a relay-bridge (see docs/onion-and-vps.md for the full guide)

A front is a small rented machine that forwards the mesh port (and optionally the restricted status port)
to your bridge at home. It holds no bridge key and no wallet. You start the link from home, so no port
opens on your home connection.

Two ways to make the link:

  A. Onion link (the provider never learns your home address)
       front-onion-link.service      socat through the VPS's own Tor client to your bridge's onion
       front-tor.torrc               the VPS's Tor client (SOCKS only)

  B. WireGuard from home (faster; the provider learns your home address)
       front-wireguard.conf          WireGuard on the VPS
       front-nftables.conf           forward rules on the VPS
       home-wireguard.conf           WireGuard at home (starts the link, keeps it alive)

On the bridge side, in either case:
  "trustedInboundSources": ["<address the front's connections arrive from>"]
so the per-address pre-auth limit does not treat the whole front as one client.
