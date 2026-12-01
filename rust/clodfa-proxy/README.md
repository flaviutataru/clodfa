# clodfa-proxy (Rust)

HTTP/1.1 reverse proxy that puts the Clodfa shield (`../clodfa-shield`) in front of any web server.

```text
visitor ──► ConnectionGuard ──► min data rate ──► crawler classify ──► Shield::decide ──► Direct / Scrub ──► your web server (upstream)
                                                                                  ├─ Challenge ─► small proof-of-work page ─► POST /__clodfa/verify ─► pass cookie
                                                                                  ├─ Tiny503   ─► exactly tiny_503() (503 + Retry-After, SEO-safe "busy")
                                                                                  └─ Drop      ─► connection closed, nothing sent
```

## Run

```bash
cd rust
cargo run -p clodfa-proxy -- --upstream http://127.0.0.1:8000 --listen 0.0.0.0:8080
cargo run -p clodfa-proxy -- -c clodfa-proxy/example.yaml --check   # validate config only
```

Flags (`--listen`, `--upstream`, `--trusted-proxy` (repeatable), `--difficulty`, `--rate`, `--burst`) override the
YAML file. Every setting with its default and meaning is in [`example.yaml`](example.yaml). Errors are plain sentences
(unknown setting names are reported with the list of valid ones). Ctrl-C or SIGTERM (systemd, Docker) stops accepting,
lets open requests finish (up to 10 s), then saves the shield state.

**State** (`state_dir`, e.g. `/var/lib/clodfa`, created 0700): `secret` (HMAC key, 0600, created on first run, start-up
refuses a group/world-readable or malformed one) and `shield.state` (bans, trust, breaker baseline). Loaded at start,
saved every `save_interval_s` (60) and on shutdown; the tables are copied under the shield lock and written to disk
outside it on a blocking thread. Without `state_dir` nothing is kept (a start-up note says so). Pass and
challenge expiry are wall-clock times, so a pass keeps exactly its `pass_ttl_s` lifetime across restarts and dies on
time, and a pass issued before a ban stops working.

## What happens to a connection

1. **ConnectionGuard** (`clodfa_shield::conn`), keyed on the socket peer (never `X-Forwarded-For`; IPv6 by /64):
   `max_connections_per_client` open connections (100) and `new_connections_per_s` (20, burst 3x). Never tightened
   under load, because one address can be a whole carrier NAT or office. Trusted proxies are exempt (they carry many
   visitors). Refused connections are closed unread. A global `max_connections` cap covers everyone.
2. **Minimum data rate** (`conn::ReadBudget`): from the first byte of a request's headers, the deadline starts at
   `header_read_timeout_s` and grows with every byte at `min_data_rate_bytes_per_s` (500), never past `header_max_s`
   (30, also hyper's ceiling, which bounds idle keep-alive). Request bodies (proxied uploads and the verify endpoint)
   get the same rule from `body_read_timeout_s` up to `body_max_s`. Too slow = connection closed.

## What happens to a request

0. **Crawlers**: `CrawlerVerifier::classify` (cache lookups, no I/O) for the client address and User-Agent:
   - in a published range file (`crawler_ranges`) or proven by reverse DNS + forward confirm → **Verified**: the shield
     skips the challenge and group limits, applies its own crawler bucket (4x the client rate), never strikes, bans or
     trusts it. Upstream sees `X-Clodfa-Reason: verified crawler`.
   - claims a crawler (Googlebot, Bingbot, Applebot, YandexBot) but not checked yet → **Pending**: queued for a
     background task that runs the DNS checks (hickory, system resolvers, 2 s per query, 8 at a time; the lock is
     never held during DNS). While pending it is served like an unverified non-browser (normal limits, new-client
     budget, no challenge, no strike or ban), within a shared pending budget (20/s, burst 100); beyond it, or with
     `crawler_dns: false`, it takes the normal path.
   - failed the check → an ordinary client (challenged like anyone else).
   Pending claims use the shield's lower rate class for unverified non-browsers.
1. **Client address**: the socket peer. `X-Forwarded-For` is read only when the peer is in `trusted_proxies`; the list
   is walked from the right, skipping trusted proxies, and the first untrusted address is the client. Entries a client
   wrote itself are never believed. IPv4-mapped IPv6 is treated as IPv4; the shield groups IPv6 by /64.
2. **Browser?** `GET`/`HEAD` + `Accept` containing `text/html` + a `User-Agent`. Only page loads are challenged (a
   challenge on a `POST` would lose the form). Lying either way gains nothing: "browser" gets a challenge, "not a
   browser" stays on the rate-limited path that never earns trust.
3. **Decide** (`Shield::decide`), then:
   - `Direct`/`Scrub`: forwarded with hop-by-hop headers removed, inbound `X-Clodfa-*` removed, `X-Forwarded-For`
     rebuilt, `X-Forwarded-Proto` set, `X-Real-IP`/`Forwarded` dropped, the `clodfa_pass` cookie removed (other cookies
     kept), `X-Clodfa-Action: direct|scrub` and `X-Clodfa-Reason` (the shield's reason) added, `Host` preserved. One pooled upstream client shared by all
     connections. **Nothing is cached.**
   - `Challenge`: `503 + Retry-After: 5`, `no-store`, `X-Robots-Tag: noindex`, a strict CSP (`script-src 'self'`,
     `connect-src 'self'`), and a ~600-byte page (about **980 bytes on the wire** with headers) that loads the solver
     from `/__clodfa/solver.<hash>.js` (2,400 bytes, `Cache-Control: public, max-age=31536000, immutable`, ETag,
     Subresource Integrity on the tag; a new script gets a new name). `/__clodfa/solver.js` serves the same file with
     a one-day cache and ETag revalidation (`304`). The solver is served before the shield, within a global budget
     (twice the reserved challenge rate, at least 100/s), since the page that needs it was already decided. The
     token is minted outside the shield lock (`Shield::decide_deferred` + `Minter`). The script (pure-JS SHA-256: `crypto.subtle` is missing on plain-HTTP sites) finds the nonce, posts
     `token=…&nonce=…` to `/__clodfa/verify` and reloads. The verify endpoint answers `204` with
     `Set-Cookie: clodfa_pass=…; Path=/; Max-Age=…; HttpOnly; SameSite=Lax` (`; Secure` when `secure_cookie` is set or
     a trusted proxy says `X-Forwarded-Proto: https`).
   - `Tiny503`: byte-for-byte `clodfa_shield::tiny_503()`.
   - `Drop`: the connection is closed without a response.

The proxy only passes, blocks or challenges. It never sends anything to any address except as the answer on the
connection it is serving.

## Connection hygiene

Max header size (`431` beyond it), max 100 headers, verify body capped
(`413`) and time-limited, upstream timeout (`504`), upstream down (`502`, plain message), global connection cap
(beyond it the proxy stops accepting and connections wait in the kernel backlog), plus the guard and minimum data rate
above. hyper rejects conflicting
`Content-Length` values; when `Transfer-Encoding` is present any `Content-Length` is dropped before forwarding and the
upstream request is re-framed (no smuggling through a lying length).

## Floods: bandwidth reserve, under-attack switch, log-only

- `challenge_bandwidth_mbit`: the upload you accept to spend on challenge pages in a flood. It sizes the reserved
  challenge budget used by `flood_mode: tiered` and by the under-attack posture:
  **challenges/s = challenge_bandwidth_mbit × 1,000,000 ÷ 8 ÷ bytes per challenge** (bytes per challenge = the full
  challenge response as sent, about 980; burst = one second's worth). 100 Mbit/s ≈ 12,800 challenges/s. 0 (default)
  keeps the built-in reserve of 50/s. The solver script is not counted: browsers cache it for a year.
- `under_attack: off | on | auto` (needs `challenge_bandwidth_mbit`). `on`: every new browser gets a challenge (Tiered
  with the bandwidth reserve); new non-browsers still get the tiny 503. **Visitors without JavaScript are not served
  while it is on.** `auto`: every 10 s the proxy measures the share of decided requests that met an empty new-client
  budget (shed, would-be shed in log-only, or let through on the reserve; the same signal in both postures). At or
  above `under_attack_engage_ratio` (0.2) for `under_attack_engage_s` (120 s, with at least 100 requests per window)
  it switches on; at or below `under_attack_release_ratio` (0.05) for `under_attack_release_s` (600 s) it switches
  off; in between, both timers reset (hysteresis). Every switch is logged with its reason. Implemented with
  `Shield::set_flood_mode` / `set_reserved_challenge`.
- `log_only: true`: group limits and the new-client and reserved budgets count what they would refuse
  (`group_would_limit`, `new_client_would_shed`, `reserved_would_shed`) without refusing. Recommended for the first
  days on a new site.

## Stats

`stats_listen: 127.0.0.1:9090` (loopback only; refused otherwise) serves plain text: responses and **bytes out per
kind of answer** (`proxied`, `challenge`, `tiny503`, `verify`, `solver`, `error`; status line + headers + body;
hyper's own `Connection: close` header is not counted), dropped connections, decisions, `under_attack`,
`challenge_wire_bytes`, `solver_bytes`, and the shield's counters. Aggregates only, no per-client data.

## Concurrency

Tokio multi-thread runtime (work stealing), one task per connection. The shield sits behind one `std::sync::Mutex`:
`decide` does no I/O and never awaits. Challenge tokens are minted **outside** the lock: the proxy calls
`Shield::decide_deferred` (a `Challenge` comes back without a token) and mints it with the shield's `Minter` (same
secret, difficulty and lifetime). Measured (release, 2-core box): lock hold per challenge decision 3.2–3.4 µs →
0.45–0.8 µs. Throughput on 2 cores is CPU-bound either way (about 180k decisions/s at 1–2 threads; +0–25% at 4
threads); the gain is the lock being free for everyone else, and it grows with cores. Sharding by client-key hash
would split the trust breaker's global baseline, so it waits for a measurement. The crawler verifier and the
connection guard have their own short locks.

## Tests

```bash
cd rust && cargo test -p clodfa-proxy   # 17 unit + 23 end-to-end (dummy upstream, raw TCP, fake DNS)
```

End-to-end: browser challenged → solves (`challenge::solve`) → cookie → proxied; wrong answer and replay refused;
non-browser scrubbed and header hygiene; flood gets the exact tiny 503; forged `X-Forwarded-For` ignored from
untrusted peers and honoured from trusted ones; `Secure` cookie behind a TLS proxy; drop mode; verify endpoint limits; chunked body with a lying length;
slowloris and oversized headers; upstream down. Wiring (`tests/wiring.rs`): Googlebot from a published range and from
a reverse-DNS-verified address is proxied, not challenged; a fake Googlebot (PTR in Google's domain, forward lookup
does not confirm) is challenged; secret and state survive a restart (a pass from the first process is accepted by the
second; secret is 0600); per-address connection cap with trusted proxies exempt; header drip below the minimum rate
cut long before hyper's ceiling; stalled upload cut. Posture (`tests/posture.rs`): the challenge is under 1.2 KB on
the wire and matches the sizing estimate, the solver file has its cache headers and 304, bytes-out are counted per
kind; under attack, new browsers are challenged beyond the budget while bots get the 503, and switching back restores
the shed; `log_only` counts without shedding. A unit test runs the page's JavaScript solver in Node (when installed)
and checks it finds the same nonce as the Rust solver.

## Not yet (see docs/HANDOFF.md)

TLS termination and HTTPS upstreams, HTTP/2 (`h2budget.rs` waits for it), WebSocket/`Upgrade` (stripped today),
zero-downtime reload with listener hand-over, periodic refresh of crawler range files (loaded at start only; fetch
them with a cron job and restart), Prometheus format and decision logs.
Pass revocation: when the shield sets `Decision::clear_pass` (revoked, forged, expired or pre-ban pass), the
response also carries `Set-Cookie: clodfa_pass=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax` (`; Secure` as for the
pass), so the browser drops it and solves a fresh challenge. Every request carries a per-connection id
(`Request::conn_id`, a counter assigned at accept): two different passes on one connection count as minting.
