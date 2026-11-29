# Clodfa `share` — mutual aid between servers

*Design note, 29 November 2026.*

## The idea

Some webmasters have strong servers with spare capacity; others run small sites on weak servers that fall over under load or attack. `share` lets a Clodfa node **lend a capped part of its power** to other sites, and lets a weak site **hand off part of its load** when it needs to.

Recipients can be:
- other webmasters running Clodfa,
- **open source projects** (docs sites, download mirrors, package repositories) that a donor chooses to support.

A donor never gives up control of its own server: lending is opt-in, capped, and can be switched off instantly.

## What can be shared

| Load type | How | Risk | Phase |
|---|---|---|---|
| Static files (images, CSS, JS, downloads, release archives) | Donor mirrors and serves **signed or content-addressed** files | Low | 1 |
| Cache for dynamic pages | Donor caches public pages with short TTLs, origin stays the source of truth | Medium | 2 |
| Scrubbing during an attack | Donor acts as an extra `shield` front, passes only clean traffic to the recipient | Higher (needs DNS/routing changes) | 3 |

Phase 1 alone covers most of the bandwidth of a typical small site, and it's the safest.

## How it works

1. **Recipient publishes a manifest**: the list of files it wants offloaded, each with its hash, signed with the recipient's key.
2. **Donor accepts** a recipient (allowlist) and declares its **caps**: max bandwidth, max storage, max requests/second, and an optional time window.
3. **Donor fetches and verifies**: a file is only served if its hash matches the signed manifest. A donor can never be tricked into serving content the recipient didn't publish.
4. **Traffic is redirected** by the recipient, from its own pages: asset URLs point to the donor's mirror hostname (or are resolved by hash, which ties in with the IPFS option in `docs/DECENTRALIZED.md`).
5. **Origin fallback**: if a donor is full or offline, assets must still load from the recipient's own server. Because the browser fetches from the donor directly, this needs a client-side fallback (a small script, or the recipient's own pages switching back to origin URLs when a donor fails health checks).

## Safety rules (non-negotiable)

- **Never an open proxy.** A donor only serves what is in a signed manifest from an accepted recipient. No arbitrary URLs, no forwarding of arbitrary traffic.
- **Hard caps, enforced by the donor.** Lending can never starve the donor's own sites. Over the cap → stop serving and let the origin answer.
- **The donor's own shield stays on.** Shared traffic goes through the same early-exit pipeline as everything else.
- **No TLS keys handed over in phase 1.** Donors serve from their own hostnames (e.g. `mirror.donor.example/recipient/...`). Serving under the recipient's domain would require trusting the donor with a certificate, which is phase 3 and opt-in.
- **Privacy-preserving logs.** Donors keep aggregate counters only (same rules as `stats`), never visitor IPs tied to the recipient's content.
- **Visitors are protected, not just donors.** JS and CSS served by a donor must carry Subresource Integrity (`integrity="sha384-…"`) in the recipient's pages, so a malicious or compromised donor can't alter what visitors run. Mirrors use a separate registrable domain, `X-Content-Type-Options: nosniff`, and manifests carry a version and an expiry date.
- **Content responsibility.** The signed manifest records who published what. Donors can drop a recipient at any time. *(A report procedure for illegal content is still to be written.)*

## Example configuration

Donor:

```yaml
share:
  donate:
    enabled: true
    caps:
      bandwidth_mbps: 200
      storage_gb: 50
      requests_per_second: 500
    recipients:
      - name: small-shop
        public_key: "ed25519:..."
      - name: some-open-source-docs
        public_key: "ed25519:..."
        category: open-source
```

Recipient:

```yaml
share:
  offload:
    enabled: true
    manifest: /var/clodfa/manifest.json   # signed list of files + hashes
    donors:
      - https://mirror.donor.example
    fallback: origin
```

## Matching donors and recipients (later)

- Start simple: donors and recipients exchange keys directly (allowlists).
- Later: an optional public directory where donors advertise spare capacity and open source projects ask for help. It can be decentralized (e.g. announced over a Nostr relay or a DHT) so no central party controls it.

## Roadmap

1. **Phase 1** — signed manifest format, donor mirror with caps and hash verification, recipient fallback logic.
2. **Phase 2** — shared public-page cache.
3. **Phase 3** — donor as emergency scrubbing front during an attack (pairs with `autoscale`).
4. **Directory** — optional discovery of donors and open source projects asking for capacity.
