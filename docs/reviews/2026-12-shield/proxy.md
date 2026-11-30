# T1 report: clodfa-proxy (branch shield-proxy, commit 7bfed28)

## What I built
New workspace crate `rust/clodfa-proxy` (lib + `clodfa-proxy` binary), tokio + hyper 1.13 / hyper-util 0.1 (all crates downloaded fine).
- **Pipeline per request**: client address → is_browser → pass cookie → `Shield::decide` → act.
  - `Direct`/`Scrub`: forwarded through one shared, pooled hyper client. Hop-by-hop headers removed (plus any named in `Connection`), inbound `X-Clodfa-*` removed, `X-Forwarded-For` rebuilt (inbound chain kept only from trusted proxies), `X-Forwarded-Proto` set, `X-Real-IP`/`Forwarded` dropped, `clodfa_pass` removed from `Cookie` (other cookies kept), `X-Clodfa-Action: direct|scrub` added, `Host` preserved. Nothing is cached.
  - `Challenge`: `503 + Retry-After: 5`, `no-store`, `noindex`, strict CSP (`script-src 'sha256-…'`, `connect-src 'self'`). The token goes in a `data-t` attribute so the script stays the same and can be hashed. The script finds the nonce, POSTs `token&nonce` to `/__clodfa/verify` → `204` + `Set-Cookie: clodfa_pass=…; Path=/; Max-Age; HttpOnly; SameSite=Lax[; Secure]` → reload. A wrong answer or a replay gets `403`.
  - `Tiny503`: a hyper response matching `tiny_503()` byte for byte (title-case headers, auto Date off). A test checks this on the wire.
  - `Drop`: the service returns an error and hyper closes the connection without sending anything.
- **Client address**: the socket peer. `X-Forwarded-For` is read only when the peer matches `trusted_proxies` (IPs/CIDR). The list is read from the right, skipping trusted hops. An unreadable entry from a trusted proxy gives an empty address, and the shield blocks it as "invalid address".
- **Hygiene**: header read timeout (slowloris), max header bytes (431), max 100 headers, verify body capped (413, checked both by Content-Length and while streaming) and time-limited, upstream timeout (504), upstream down (502), global connection cap. When `Transfer-Encoding` is present, `Content-Length` is dropped before forwarding, so a lying length cannot be used for smuggling.
- **Config**: YAML (`serde_yaml_ng`, `deny_unknown_fields`, following the project's "configurable by YAML" convention) plus CLI flags (`--listen --upstream --trusted-proxy --difficulty --rate --burst --check`). Errors are plain sentences, e.g. "upstream is missing: say where your real web server is (example: …)". The ShieldConfig is built with `..ShieldConfig::default()`, so it merges cleanly with T2/T3.
- **Graceful stop**: Ctrl-C stops accepting new connections and gives open ones 10 s to finish. `TODO(T2)` hooks for `load_state`/periodic `save_state`/final `save_state` are in `Server::run`.
- Docs: crate README, `example.yaml`, HANDOFF §3/§5 (T1 ticked with notes), CLAUDE.md layout, shield README.

## Design choices and rejected alternatives
- **One `std::sync::Mutex<Shield>`**. `decide` does no I/O and never awaits, so the lock is held about 1 µs. *Rejected*: an async mutex (overhead for nothing). *Rejected for now*: sharding by key hash. Each `Shield` owns a random HMAC secret and a global trust-breaker baseline, so shards would split the breaker's view. Worth doing after T2 makes both shared.
- **Challenge only GET/HEAD page loads**. A challenge on a POST would lose the form. Lying gains nothing: a client claiming to be a browser gets a challenge; one claiming not to be stays on the rate-limited path that never earns trust.
- **Pure-JS SHA-256 instead of `crypto.subtle`** (Python `BROWSER_JS`). `subtle` does not exist on plain-HTTP origins, and one promise per hash is slow. A unit test runs the page script in Node and checks it finds the same first nonce as `challenge::solve`.
- **Challenge status 503** rather than 200 (would get indexed) or 403 (reads as "forbidden"). Consistent with the SEO-safe "busy" rule.
- **Verify as its own POST endpoint**, not query parameters: tokens stay out of URLs, logs and Referer, and the body can be capped.
- **Rejected**: writing raw `tiny_503()` bytes to the socket by bypassing hyper. Rebuilding it as a hyper response is byte-identical and keeps one code path.

## Known limitations
- No TLS termination, no HTTPS upstream, no HTTP/2, no WebSocket (`Upgrade` is stripped).
- No per-IP connection caps or minimum-data-rate rule (only a fixed header timeout). Pre-`decide()` attacks (review §21) are only partly covered.
- No listener hand-over / zero-downtime reload. Config is read once at start.
- `MonotonicClock` starts at 0 on every start and the secret is random per process, so a restart invalidates every pass cookie and challenge. T2 needs a wall-clock-based expiry for persisted tokens.
- Search engines get the challenge on HTML pages until T4 (verified crawlers).
- No metrics or decision log. `X-Clodfa-Action` is not signed yet (signing shield).
- Direct and Scrub are forwarded the same way. "Scrub" means header hygiene only.

## Next
1. T2: persistent secret/state. Wire the `TODO(T2)` hooks and switch token expiry to wall-clock time. Then shard the shield.
2. Per-IP connection caps and a minimum header data rate (stage 1 of the three-tier order).
3. Verified crawlers (T4) before any real deployment.
4. rustls + ACME, then HTTP/2 with frame/reset budgets. Listener hand-over reload.
5. Prometheus counters and a ring-buffer decision log. A `bench/` load test against Nginx.

## 10-line summary
1. New crate `rust/clodfa-proxy` (tokio + hyper 1.x), committed on `shield-proxy` (7bfed28).
2. Every request → `Shield::decide` → proxy / challenge / exact tiny 503 / drop.
3. The challenge page carries a hashed-CSP pure-JS PoW solver, checked against the Rust solver in Node.
4. `/__clodfa/verify` sets `clodfa_pass` (HttpOnly, SameSite=Lax, Secure when TLS).
5. `X-Forwarded-For` is trusted only from configured proxies, read from the right.
6. Header hygiene: hop-by-hop and inbound `X-Clodfa-*` stripped, pass cookie hidden from the app, no caching.
7. Limits: header timeout/size, verify body cap and timeout, upstream timeout, connection cap, smuggling guard.
8. YAML + CLI config with plain-language errors and `--check`. `TODO(T2)` state hooks.
9. Tests: 22 new (12 unit + 10 end-to-end); workspace 47 Rust + 49 Python green; clippy -D warnings and fmt clean.
10. Missing: TLS, HTTP/2, WebSocket, per-IP connection caps, hot reload, verified crawlers, metrics.
