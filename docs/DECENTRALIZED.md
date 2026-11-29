# Decentralized options for Clodfa

*Research note, 29 November 2026. Proposed module: `dweb/`.*

Goal: let people who build decentralized systems use Clodfa as their edge, without giving up what makes Clodfa useful (shield, cache, light footprint). Clodfa does not reimplement these networks. It runs or proxies a mature daemon behind the shield, and each integration is one more stage or backend in a Clodfa pipeline.

## Summary

| Option | What it gives | Maturity | Fits in | Effort |
|---|---|---|---|---|
| IPFS + DNSLink gateway | Content-addressed sites served from your domain | Mature (Kubo) | `static` backend | Low |
| Tor onion service | Reachable without a public IP, censorship-resistant, built-in anti-DoS PoW | Mature (Tor ≥ 0.4.8) | extra listener for `shield` | Low |
| Yggdrasil mesh | Every node gets a stable encrypted IPv6 address, works over any link | Usable, still alpha-labelled | extra listener | Medium |
| Nostr relay | Host a relay for decentralized social/messaging apps | Mature (strfry) | proxied backend + `shield` rate limits | Low–medium |
| libp2p over HTTP | HTTP semantics between peers, `/.well-known/libp2p` discovery | Experimental (go-libp2p only) | future `p2p` adapter | High |
| Peer-assisted delivery (WebRTC/WebTorrent) | Visitors share bandwidth with each other | Mature libs, privacy cost | optional `static` mode | Medium |

## 1. IPFS + DNSLink gateway (recommended first)

- Run Kubo next to Clodfa; Clodfa terminates TLS and caches, Kubo serves content.
- The IPFS docs describe a DNSLink-only gateway: `Gateway.NoFetch = true` (serve only what is pinned locally, never fetch arbitrary CIDs), DNSLink disabled globally and enabled only for your own hostnames via `Gateway.PublicGateways`.
- DNS: an A record to the server, and a TXT record `_dnslink.<domain>` = `dnslink=/ipfs/<CID>`. Publishing a new version = pin the new CID + update the TXT record.
- Why it fits: content is immutable and addressed by hash, so it caches perfectly in `static`, and anyone else can mirror it.
- Safety: keep `NoFetch` on. An open gateway serves anyone's content from your domain and gets abused for phishing.

## 2. Tor onion service (recommended first)

- Expose the same site as a `.onion` address, alongside or instead of a public IP.
- Since Tor 0.4.8 (August 2023), onion services have a proof-of-work defense: under load the service publishes a suggested effort, clients solve a puzzle, and requests are queued by effort. It is dormant until overload. Options: `HiddenServicePoWDefensesEnabled 1`, `HiddenServicePoWQueueRate`, `HiddenServicePoWQueueBurst`.
- This is the same philosophy as Clodfa's shield (make attackers pay, stay invisible to normal users), so the onion listener is a natural shield companion.
- Caveats: clients without PoW support get lowest priority during an attack; PoW needs Tor built with GPL support; Arti did not support it yet as of mid-2025. Source IPs are hidden, so per-IP trust (7-day rule) does not apply on this listener; rely on Tor's PoW and per-circuit limits instead.

## 3. Yggdrasil mesh

- An end-to-end encrypted IPv6 overlay: each node derives its address from its key, and traffic routes across peers over any link.
- `yggstack` runs it in userspace, so Clodfa can listen on a Yggdrasil address without root or a TUN device.
- A Clodfa node on a mesh can serve sites with no ISP or DNS involved (useful for community and emergency networks).
- Shield note: Yggdrasil addresses are tied to keys and cheap to generate, so group and rate-limit by peer link, not only by address.

## 4. Nostr relay

- strfry is a widely used self-hosted relay. Clodfa can sit in front of it: TLS, WebSocket proxying, and shield rate limits per key/IP.
- A relay is a cheap-to-abuse target (spam events), so this is where a Clodfa early-exit pipeline helps: signature check → per-pubkey rate limit → content filters, cheapest first.
- ActivityPub bridges to Nostr exist (e.g. Mostr), so one relay can reach the Fediverse too.

## 5. libp2p over HTTP (watch, don't build yet)

- libp2p can carry HTTP over peer connections (WebTransport, WebRTC, hole-punched QUIC), and a node can advertise an HTTP transport and publish its protocols at `/.well-known/libp2p`.
- The libp2p team presents it as experimental, in go-libp2p only. Revisit when it stabilises; a Go adapter would let Clodfa act as a libp2p-reachable edge.

## 6. Peer-assisted delivery (optional, off by default)

- Visitors fetch chunks from each other over WebRTC (WebTorrent-style), cutting server bandwidth.
- Privacy cost: peers see each other's IP addresses. That conflicts with the `stats` module's no-personal-data promise, so it must be opt-in and clearly disclosed.

## Proposed design

```
dweb/
├── ipfs/      # Kubo config generator (DNSLink-only, NoFetch) + static backend
├── onion/     # torrc generator with PoW defenses on
├── ygg/       # yggstack listener config
├── nostr/     # strfry proxy + relay-specific shield pipeline
└── README.md
```

- Configured by YAML like the rest of Clodfa; each option is off unless enabled.
- The shield stays in front of everything. Decentralized does not mean unprotected.
- Clodfa generates configs for the real daemons rather than forking them, so it stays light.

## Suggested order

1. `dweb/ipfs` (DNSLink gateway) and `dweb/onion` (PoW on): mature, low effort, big value.
2. `dweb/nostr` with a relay-specific shield pipeline.
3. `dweb/ygg` for mesh deployments.
4. libp2p adapter once the HTTP integration leaves experimental status.

## Sources

- IPFS — Setup a DNSLink gateway with Kubo and Caddy: https://docs.ipfs.tech/how-to/websites-on-ipfs/dnslink-gateway/
- IPFS — Gateway best practices: https://docs.ipfs.tech/how-to/gateway-best-practices
- Tor — Proof-of-work for onion services: https://onionservices.torproject.org/technology/security/pow/
- Tor blog — Introducing PoW defense for onion services: https://blog.torproject.org/introducing-proof-of-work-defense-for-onion-services
- libp2p blog — HTTP and libp2p: https://blog.libp2p.io/blog/2023-09-20-http-p2p/
- Yggdrasil — About: https://yggdrasil-network.github.io/about.html
- yggstack: https://github.com/yggdrasil-network/yggstack
- strfry: https://github.com/hoytech/strfry
- Mostr (Fediverse–Nostr bridge): https://soapbox.pub/blog/mostr-fediverse-nostr-bridge/
