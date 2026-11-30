# clodfa-proxy (Rust)

HTTP/1.1 reverse proxy that puts the Clodfa shield (`../clodfa-shield`) in front of any web server.

```text
visitor ──► clodfa-proxy ──► Shield::decide ──► Direct / Scrub ──► your web server (upstream)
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
(unknown setting names are reported with the list of valid ones). Ctrl-C stops accepting and lets open requests finish
(up to 10 s).

## What happens to a request

1. **Client address**: the socket peer. `X-Forwarded-For` is read only when the peer is in `trusted_proxies`; the list
   is walked from the right, skipping trusted proxies, and the first untrusted address is the client. Entries a client
   wrote itself are never believed. IPv4-mapped IPv6 is treated as IPv4; the shield groups IPv6 by /64.
2. **Browser?** `GET`/`HEAD` + `Accept` containing `text/html` + a `User-Agent`. Only page loads are challenged (a
   challenge on a `POST` would lose the form). Lying either way gains nothing: "browser" gets a challenge, "not a
   browser" stays on the rate-limited path that never earns trust.
3. **Decide** (`Shield::decide`), then:
   - `Direct`/`Scrub`: forwarded with hop-by-hop headers removed, inbound `X-Clodfa-*` removed, `X-Forwarded-For`
     rebuilt, `X-Forwarded-Proto` set, `X-Real-IP`/`Forwarded` dropped, the `clodfa_pass` cookie removed (other cookies
     kept), `X-Clodfa-Action: direct|scrub` added, `Host` preserved. One pooled upstream client shared by all
     connections. **Nothing is cached.**
   - `Challenge`: `503 + Retry-After: 5`, `no-store`, `noindex`, and a strict CSP allowing only the page's own script
     (by hash). The script (pure-JS SHA-256: `crypto.subtle` is missing on plain-HTTP sites) finds the nonce, posts
     `token=…&nonce=…` to `/__clodfa/verify` and reloads. The verify endpoint answers `204` with
     `Set-Cookie: clodfa_pass=…; Path=/; Max-Age=…; HttpOnly; SameSite=Lax` (`; Secure` when `secure_cookie` is set or
     a trusted proxy says `X-Forwarded-Proto: https`).
   - `Tiny503`: byte-for-byte `clodfa_shield::tiny_503()`.
   - `Drop`: the connection is closed without a response.

The proxy only passes, blocks or challenges. It never sends anything to any address except as the answer on the
connection it is serving.

## Connection hygiene

Header read timeout (slowloris), max header size (`431` beyond it), max 100 headers, verify body capped
(`413`) and time-limited, upstream timeout (`504`), upstream down (`502`, plain message), global connection cap
(beyond it the proxy stops accepting and connections wait in the kernel backlog). hyper rejects conflicting
`Content-Length` values; when `Transfer-Encoding` is present any `Content-Length` is dropped before forwarding and the
upstream request is re-framed (no smuggling through a lying length).

## Concurrency

Tokio multi-thread runtime (work stealing), one task per connection. The shield sits behind one `std::sync::Mutex`:
`decide` does no I/O and never awaits, so the lock is held about a microsecond. Sharding by client-key hash is the
next step once the trust circuit breaker is shared and the secret is persistent (T2); today each `Shield` owns both,
so shards would change behaviour.

## Tests

```bash
cd rust && cargo test -p clodfa-proxy   # 12 unit + 10 end-to-end (dummy upstream, raw TCP)
```

End-to-end: browser challenged → solves (`challenge::solve`) → cookie → proxied; wrong answer and replay refused;
non-browser scrubbed and header hygiene; flood gets the exact tiny 503; forged `X-Forwarded-For` ignored from
untrusted peers and honoured from trusted ones; `Secure` cookie behind a TLS proxy; drop mode; verify endpoint limits; chunked body with a lying length;
slowloris and oversized headers; upstream down. A unit test runs the page's JavaScript solver in Node (when installed)
and checks it finds the same nonce as the Rust solver.

## Not yet (see docs/HANDOFF.md)

TLS termination and HTTPS upstreams, HTTP/2, WebSocket/`Upgrade` (stripped today), persistent secret and state (T2:
`save_state`/`load_state` hooks marked `TODO(T2)` in `Server::run`), per-IP connection caps, zero-downtime reload with
listener hand-over, verified crawlers (T4: search engines currently receive the challenge on HTML pages), metrics and
decision logs.
