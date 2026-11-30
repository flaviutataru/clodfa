# Edge defenses: verified crawlers and connection-level attacks

Status: design + pure-logic prototypes in `rust/clodfa-shield/src/{crawler,conn,h2budget}.rs` (33 new tests, no networking). Answers PROJECT.md section 21.2 items 3 and 4 and tasks T4 / M2 connection-level items.

Honesty note: web fetches were partly blocked in this session. Claims marked (unfetched) come from the researcher's background knowledge and must be re-checked against the vendor page before release.

## 1. Verified crawlers (T4)

**What vendors say.** Google: reverse-DNS the IP, require the name to be in `googlebot.com`, `google.com` or `googleusercontent.com`, forward-resolve that name and require the original IP. Google also publishes CIDR JSON files (`common-crawlers.json`, `special-crawlers.json`, `user-triggered-fetchers.json`, `user-triggered-fetchers-google.json`, `user-triggered-agents.json`) under `developers.google.com/static/crawling/ipranges/`. The page gives no cache or refresh guidance. Bing: `search.msn.com` PTR plus `bingbot.json` (unfetched); Apple `applebot.apple.com`, Yandex `yandex.ru/.net/.com` (unfetched).

**Design (implemented in `crawler.rs`).**
- Order: published ranges first (memory lookup, no DNS), then the rDNS cache, then queue. Only a client whose User-Agent *claims* a crawler is ever queued: unknown clients cost no memory and no DNS.
- `classify()` never does I/O. A worker drains `next_pending()` and calls `verify()` with a real resolver (1 to 2 s timeout), behind a `Resolver` trait so tests use a fake.
- Suffix match on a dot boundary (`evilgooglebot.com`, `googlebot.com.evil.net` fail); case and trailing dot normalised; IPv4-mapped IPv6 folded; at most 4 PTR names examined.
- Cache (bounded LRU, 50k): verified 24 h, rejected 1 h, DNS temporary error 30 s. A temporary error never becomes "impostor".
- Range loader is all-or-nothing and refuses a file with no prefixes, > 2 MiB, > 20k prefixes, or prefixes broader than /16 (v4) or /32 (v6): a poisoned file must not turn into "everyone is Googlebot". On failure the previous list stays. Refresh daily with conditional GET; Clodfa's own refresh must be pull-only and over HTTPS.
- **While pending:** no challenge, no strike, no ban (never block a real crawler by mistake), but the claimant draws on one global `PendingBudget`; when empty it falls to the normal path. So a fake-Googlebot flood cannot bypass the shield.
- **Verified:** exempt from challenge and ban, still rate-limited (own bucket), **never trusted**: `Status` has no trust field, so the trust store cannot be fed from it.
- **Impostor:** ordinary client. Optional evidence draft for human review.
- Not done: `Shield` is unchanged. Integration is a pre-step in the proxy: `classify` then branch on `Status::handling()`.

## 2. Connection-level attacks (before `Shield::decide`)

| Attack | What it is | What others do | Clodfa budget |
|---|---|---|---|
| Slowloris | Many connections held open with a byte every few seconds | Apache `mod_reqtimeout` (min data rate), nginx `client_header_timeout`, HAProxy `timeout http-request` (unfetched; also LEARNING_FROM_SERVERS.md) | `ReadBudget`: 10 s initial, +1 s per 500 B, hard max 30 s, 64 KiB headers; body 20 s initial, 5 min max. Idle keep-alive 60 s |
| Connection floods | Exhaust fds/memory with idle connections | HAProxy stick-table `conn_cur`, nginx `limit_conn` | `ConnectionGuard`: 20k total, 100 per client (IPv6 grouped by /64), 20 under pressure (> 80% full), 20 new conn/s per client |
| TLS handshake flood | Cheap to start, costly (CPU) to finish | Rate limits before TLS, handshake timeouts | cap 2000 handshaking total, 8 per client, 5 s handshake timeout, 10 failures/min puts the client in a 60 s penalty box (silent close) |
| Rapid Reset, CVE-2023-44487 | HEADERS + RST_STREAM in a loop; reset streams stop counting against MAX_CONCURRENT_STREAMS while the server still works. Peaks ~398M rps reported by Google (unfetched: Google/Cloudflare posts were blocked) | Count resets, close the connection; RFC 9113 says to track and limit such features | `H2Budget`: client resets <= 100 / 10 s, reset:stream ratio <= 0.5 once 50 streams, cancelled-but-still-running <= 64; GOAWAY ENHANCE_YOUR_CALM |
| CONTINUATION flood, CVE-2024-27983 and 7 more | Header block never gets END_HEADERS; memory or CPU grows. Hits Node, Envoy, Go, nghttp2, Apache httpd, Tempesta and others (CERT VU#421644) | Per-vendor patches; no protocol fix | header block <= 64 KiB, <= 8 CONTINUATION frames, complete within 5 s, stray CONTINUATION = PROTOCOL_ERROR |
| MadeYouReset, CVE-2025-8671 | Client crafts invalid frames so the *server* emits RST_STREAM; client-reset counters see nothing | Rapid Reset mitigations mostly cover it; Pingora users update Rust `h2` >= 0.4.11 (Cloudflare) | `on_server_reset` budget <= 20 / 10 s plus the shared cancelled-in-flight cap |
| Control floods | PING/SETTINGS/PRIORITY/empty DATA | nghttp2 and others cap outbound queues | <= 100 / 10 s (WINDOW_UPDATE not counted) |

Other limits: MAX_CONCURRENT_STREAMS 100 (RFC 9113 advises not below 100, unfetched), 1000 streams per connection then graceful GOAWAY (nginx `keepalive_requests` default 1000, unfetched). Pin `h2`/`hyper` at or above the fixed versions and add `cargo audit` to CI.

**Wiring.** Accept loop: `admit()` before any read; `release()` in a drop guard. A connection that trips an H2 budget or a read deadline reports a strike for its client key to the shield. These are the numbers to benchmark (docs/BENCHMARK_TARGETS.md), not proven values.

## 3. Problems or gaps in the current design

1. **Clock coupling:** `RateLimiter` and the new types take `now_ms`; the proxy must use one monotonic clock source for all.
2. **503 SEO note is incomplete:** crawler verification must also cover Bing/Apple/Yandex JSON range files being refreshed; a stale list silently downgrades real crawlers to pending.
3. **Rate-limit multiplier trust:** verified crawlers need their own limiter or they share buckets with an attacker spoofing nothing; plan a per-operator bucket.
4. **Per-IP only is weak behind NAT/CGNAT:** connection caps of 100 per IPv4 punish shared addresses; make caps configurable and prefer pass-cookie-based exemptions at HTTP level.
5. **PROXY protocol / XFF:** connection caps must use the real peer address, not X-Forwarded-For (spoofable). Only after a trusted PROXY header.
6. **Server-side resets are invisible** to most H2 libraries' hooks; confirm hyper/h2 exposes them (or fork/patch), otherwise MadeYouReset accounting is impossible.
7. **HTTP/3 (QUIC)** has its own variants (e.g. stream reset, amplification, retry tokens); not covered here.
8. Tuning risk: all budgets can trip real heavy users; ship in log-only mode first.

## Sources (actually fetched)
- Google, Verify requests from Google crawlers and fetchers: https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests?hl=en
- CERT/CC VU#421644 (CONTINUATION): https://kb.cert.org/vuls/api/421644/
- Cloudflare, MadeYouReset: https://blog.cloudflare.com/madeyoureset-an-http-2-vulnerability-thwarted-by-rapid-reset-mitigations
- Blocked, not read: Bing verify page, Google and Cloudflare Rapid Reset posts, RFC 9113, nginx http2 docs.
