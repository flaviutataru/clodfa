# Learning from existing servers: ideas for Clodfa

> **How to read this.** A design study of how Nginx, Apache httpd, Varnish, HAProxy, Caddy, Envoy and Pingora solve the problems Clodfa must solve. It is about **ideas and documented behaviour only**: Clodfa writes its own code and copies none (HAProxy is GPL: read its documentation, never its code). The Pingora figures come from Cloudflare's blog; the rest summarizes official documentation, so check exact directive names and defaults in the linked docs before relying on them. **Feature freeze:** anything here that isn't already in [`ROADMAP.md`](ROADMAP.md) is a parked idea for after v1.0, to be filed as an issue labelled `idea`, not new scope.

Scope: design ideas and documented behaviour only. No source code was read or is reproduced; Clodfa should write its own implementation. Context: Clodfa is a self-hosted edge layer (shield first, then layered cache, search, easy setup), Rust, MIT licence, early-exit pipeline of stages with requires/provides/cost/exit rate.

Note on evidence: the Pingora claims below were checked against Cloudflare's blog. Other points come from the projects' official documentation and well-known public write-ups, summarised from memory; verify exact directive names and defaults against the linked docs before putting them in Clodfa's docs.

## Top 15 takeaways for Clodfa

1. **Multi-threaded, shared state beats per-process workers for a proxy.** Pingora left Nginx partly because per-worker connection pools fragment reuse and requests pinned to one worker unbalance cores. Use Tokio-style multi-thread with work stealing by default; keep thread-per-core/io_uring as an opt-in fast path, not the baseline.
2. **Connection reuse to the origin is a huge, cheap win.** Pingora reported reuse rising from 87.1% to 99.92% for one customer. Build one shared upstream pool from day one.
3. **Zero-downtime upgrade is a requirement, not a feature.** Nginx (binary swap via signals), HAProxy (seamless reload passing listening sockets), Envoy (hot restart / drain) and Pingora (socket hand-over to a new process) all solve it. Design listener-FD hand-over plus connection draining in T1.
4. **Cheapest-check-first is validated; add hard connection-level limits before HTTP parsing.** Slowloris protection needs header/body read timeouts and per-IP connection caps, which Clodfa's pipeline must apply before request decisions.
5. **HAProxy stick tables are the model for the shield's counters.** Small keyed tables with expiry, multiple counters per key (rate, connections, errors), peers replication. Clodfa's capped LRU tables are the same idea; add per-key multi-metric records and optional sync between instances.
6. **Rate limit with a token/leaky bucket plus burst, keyed on a configurable key** (Nginx `limit_req`, Envoy local/global rate limit). Make the key (IP, /64, header, cookie) a config choice and make "delay" an action distinct from "reject".
7. **Defend HTTP/2 by counting abuse, not just bytes.** Rapid Reset (CVE-2023-44487) forced all servers to cap stream resets per connection and concurrent streams. Put per-connection budgets (new streams, resets, empty frames, header size) in the design and in tests.
8. **Cache lock / request coalescing is the single most valuable cache feature under load.** Varnish (waiting list), Nginx (`proxy_cache_lock`) and Pingora (cache lock) all collapse concurrent misses into one origin fetch. Include a lock timeout and an escape (let waiters through if the leader is slow).
9. **Grace/stale is the DDoS cache feature.** Varnish grace, Nginx `stale-while-revalidate`/`stale-if-error`/`proxy_cache_use_stale`: serve stale while refreshing in background and when origin is down. Pair with the shield's "busy" mode.
10. **Purge needs tags and bans, not only URL purge.** Varnish bans (lazy, regex/expression, checked at lookup) and surrogate keys / cache tags let one event invalidate many objects. Provide tag purge plus "soft purge" (mark stale rather than delete).
11. **Cache keys must be explicit, normalised and Vary-aware.** Normalise host, strip tracking params, sort query args, handle `Vary` with a small allow-list. Wrong keys cause the worst cache bugs (cache poisoning, data leaks) and Clodfa's "never cache logged-in pages" rule depends on it.
12. **Caddy shows the usability bar:** automatic HTTPS (ACME, renewal, OCSP stapling), safe defaults, a tiny config file, a JSON API for live config. Make "domain name in, HTTPS out" the Clodfa default path.
13. **Config: validate first, apply atomically, keep the old one running.** Nginx `-t`, Caddy `validate`/adapt, HAProxy `-c`, Envoy xDS. Avoid per-directory runtime config like `.htaccess` (hot-path filesystem lookups, scattered, hard to audit). One central, versioned, diffable file; plain-language errors with line numbers.
14. **Extensibility via a stable phase/stage model plus sandboxed plugins.** Pingora's request phases (early request, upstream selection, response filter, logging) and Envoy filters map directly onto Clodfa stages with requires/provides/cost. Offer WASM (proxy-wasm style) for third parties; avoid loadable native modules compiled against internals.
15. **Memory safety is a selling point and a discipline.** Nginx, Apache and HAProxy have all had memory-corruption CVEs (Nginx HTTP/2 and mp4 module bugs, Apache request-smuggling and mod_* overflows, HAProxy HTTP/2 and smuggling issues). Keep `unsafe` minimal and isolated, fuzz the HTTP parser and every protocol edge, and be strict on request smuggling (reject ambiguous Content-Length/Transfer-Encoding).

---

## 1. Concurrency, connections, graceful reload

| Server | Model (design level) | Reload / upgrade | Licence |
|---|---|---|---|
| Nginx | Master + N single-threaded event-loop workers (epoll), non-blocking; thread pool only for blocking file IO | SIGHUP spawns new workers with new config, old ones drain; binary upgrade by launching new master and passing sockets | BSD-2 |
| Apache httpd event MPM | Processes x threads; listener threads hand idle keep-alive connections to an event loop so worker threads are not tied up by idle clients | Graceful restart: children finish current requests | Apache-2.0 |
| Varnish | Thread pools (a few pools, many worker threads each), acceptor thread per listener; threads are cheap and cached in-memory | VCL is compiled to C and loaded at runtime; new VCL activated without restart, old one retired when unused. Cache survives VCL change, not process restart (persistence is weak) | BSD-2 |
| HAProxy | Multi-threaded event loops (one process, N threads, since 2.x), strong CPU affinity options, lock-minimising design | Seamless reload: new process takes listening sockets from old over a UNIX socket, old drains | GPLv2 (community) |
| Caddy | Go runtime goroutines; one goroutine per connection | Config reload via API/admin endpoint; graceful with draining; no dropped connections | Apache-2.0 |
| Envoy | Main thread (control) + N worker threads each with its own event loop; connections pinned to a worker, minimal shared state ("share nothing", with thread-local config snapshots) | Hot restart (parent/child over shared memory/socket hand-over) plus xDS dynamic config with no restart needed for most changes | Apache-2.0 |
| Pingora | Tokio multi-thread runtime with work stealing; shared pools across threads | Graceful upgrade: new process receives listener sockets from the old, old drains | Apache-2.0 |
| Traefik / H2O / OpenResty | Go goroutines / libuv-style loop with multiple threads / Nginx core plus LuaJIT | Dynamic config watchers / Nginx-like / Nginx-like | MIT / MIT / BSD-2 |

What to take:
- **Pinning vs stealing is a real trade-off.** Nginx and Envoy pin connections to a worker, which gives cache-friendly, lock-free state but uneven load with few heavy connections. Pingora argues for stealing plus shared pools. Clodfa's per-client tables (shield) benefit from sharding by client key to avoid locks; pools and cache benefit from sharing. Decision: shard shield counters by key hash (lock-free per shard), share upstream pool and cache index with fine-grained locking.
- **Separate idle connections from busy ones** (Apache event MPM). Rust async makes this natural, but cap total connections and memory per connection.
- **Draining reload**: keep sockets open across the upgrade; reload config in a new generation and let old generations finish; persist ban/trust state (T2) so an upgrade does not reset the shield.
- Avoid Varnish's weakness: warm cache lost on restart. Add optional on-disk/warm restart for the L1 index.

## 2. Rate limiting and DDoS defences

- **Nginx** `limit_req` (leaky bucket with burst, optional `nodelay`), `limit_conn` (concurrent connections per key), timeouts (`client_header_timeout`, `client_body_timeout`, `send_timeout`), buffer size caps. Shared-memory zones with LRU eviction. Weakness: counters per Nginx instance only, limited actions (reject/delay), coarse keys.
- **HAProxy** stick tables: keyed records (IP, header, etc.) storing request rate, connection rate, concurrent connections, error rate, with ACLs to `tarpit`, `deny`, `silent-drop`, or track a client across frontends; peers section synchronises tables between nodes; early `tcp-request` rules evaluate before HTTP parsing. This is the best-documented model for Clodfa's shield. Also `timeout http-request` for slowloris and `maxconn` queueing with backpressure.
- **Apache** `mod_reqtimeout` (minimum data rate for headers/body, directly aimed at slowloris), `mod_evasive`/`mod_qos` (third party, per-client limits). Lesson: slowloris defence is a minimum-rate rule, not just a fixed timeout.
- **Envoy** local rate limit (token bucket per route/listener), global rate limit via an external service, overload manager (resource monitors that shed load or stop accepting when memory/fd/CPU is high), connection limit filter, `max_concurrent_streams`, and HTTP/2 flood protections (outbound frame queue limits, consecutive-empty-frame limits, reset-stream rate limiting added after Rapid Reset).
- **Rapid Reset (Oct 2023)**: attackers open and immediately cancel streams, bypassing concurrent-stream limits. Servers responded with per-connection counters of resets/streams opened per interval and closing the connection past a threshold (Nginx, Envoy, HAProxy, Go and others shipped fixes). Related: CONTINUATION flood (2024) showed unbounded header-frame sequences; MadeYouReset (2025) abused server-triggered resets. Lesson: treat every HTTP/2 frame type as a budget.
- **Cloudflare's own lesson**: most mitigation happens before the proxy (kernel/XDP, iptables-style drops); the proxy handles what slips through. Aligns with Clodfa's eBPF/XDP plan, but XDP is a later optimisation; correct userspace limits first.

What to take: (a) a three-tier order: socket-level limits (accept rate, per-IP connection cap, minimum data rate), protocol-level budgets (H2 frames/streams/resets, header sizes), then HTTP-level pipeline (rate limit, trust, challenge); (b) actions as a closed set: pass, delay/tarpit, challenge, 503, drop; (c) multi-counter records per key; (d) optional overload mode that sheds low-trust traffic when CPU/memory crosses a threshold (Envoy overload manager idea); (e) hierarchical keys (/64, /48) for IPv6 as already planned in T3.

## 3. Caching

- **Varnish** is the reference design. Hash-based object lookup with a configurable key (VCL `vcl_hash`), **request coalescing via the waiting list** (concurrent misses queue on one busy object; hit-for-miss/"hit-for-pass" markers prevent serialising uncacheable responses), **grace** (serve expired object while background fetch refreshes, and keep objects for a grace/keep window for error cases), **bans** (a list of expressions matched lazily against objects at lookup or by a background "ban lurker"), **soft purge**, `Vary` handling by variants under one hash, streaming delivery of a miss while it is still being fetched, and storage backends (malloc, file; enterprise adds persistence). Surrogate-key tagging is done by the common xkey/ `Surrogate-Key` pattern (also used by Fastly and Cloudflare cache tags).
- **Nginx** `proxy_cache`: key from `proxy_cache_key`, `proxy_cache_lock` (+ lock timeout, lock age), `proxy_cache_use_stale` (error/timeout/updating), `proxy_cache_background_update`, `proxy_cache_min_uses`, a cache manager/loader process, purge only in the commercial edition (open source needs third-party modules). Lesson: put purge in the free core.
- **Pingora** ships a cache framework with cache lock, stale-while-revalidate/stale-if-error, eviction (LRU variants), predictor for uncacheable responses, and hooks to define key, cacheability and variance. Lesson: expose cache decisions as hookable stages.
- **Caddy** has a cache module (third party) with a simple cache-key and TTL model; Apache has `mod_cache` with known weak coalescing (thundering herd historically). Avoid.

What to take for `docs/CACHE.md`/T6:
- Implement **coalescing with a timeout and a leader election**, including a "hit-for-pass"-style negative marker for uncacheable URLs so they never queue.
- **Grace + stale-if-error as defaults** under shield "busy" mode.
- **Tags** (surrogate keys) and **lazy bans** with soft purge, authenticated purge API; consider a generation counter per tag (O(1) invalidation) instead of scanning.
- **Key normalisation** rules and a safety allow-list for `Vary`; never cache responses with `Set-Cookie`, `private`, `no-store` or requests with auth (already rule 5) - make this a hard check outside user config.
- Stream a miss to waiting clients as it arrives; do not buffer whole bodies in memory (cap per-object size, spill to disk).
- Admission control (second-hit/min-uses, TinyLFU-style) so scans and attack URLs do not evict the hot set; memory caps per layer.

## 4. Configuration and ease of use

- **Caddy** is the usability benchmark: automatic HTTPS and renewal, sane TLS defaults, a short human-readable Caddyfile that adapts to a canonical JSON config, live config changes through an API with atomic apply and rollback on failure, `caddy validate`.
- **Nginx** config is powerful but has traps: `if` is evil, location matching rules, inheritance surprises of `add_header`/`proxy_set_header`, behaviour differences between contexts. `nginx -t` is good and should be copied.
- **Apache `.htaccess`**: per-directory distributed config, parsed on every request path walk (`AllowOverride`), slow, a security and audit hazard, and a frequent source of rewrite-rule bugs. Clodfa's importer (`clodfa import`) must read it, but Clodfa itself should never support it at runtime.
- **HAProxy** has strict, validated, sectioned config with `-c` check and clear warnings; steep learning curve but predictable.
- **Envoy** shows the cost of verbose YAML plus xDS: powerful but unusable by small sites. Do not copy the verbosity; do copy the idea of a control API.
- **Traefik** auto-discovery (Docker labels, file provider hot reload) is pleasant for container users.

What to take: one YAML (already planned) with presets ("small WordPress site"), `clodfa check` that validates the pipeline (green/red links) and prints plain-language errors, atomic reload that falls back to the running config, a `--dry-run` for the importer, and a "why was this request blocked" explain mode (Caddy-style logs plus decision trace).

## 5. Extensibility

- **Nginx/Apache modules**: native C, compiled against server internals; Nginx dynamic modules must match build flags; Apache has many hooks (very flexible but a huge attack surface, and third-party modules caused many CVEs). Lesson: native plugins are fast but fragile and unsafe.
- **OpenResty**: LuaJIT inside Nginx phases (`access_by_lua`, `content_by_lua`); wide adoption for custom logic and WAFs. Lesson: phase-based scripting is how people extend proxies in practice. Pingora's blog cites Lua's limits (performance, no static types).
- **Envoy**: ordered HTTP filter chain with typed config; **proxy-wasm** gives sandboxed filters in multiple languages; also external processing/ext_authz (gRPC call-outs). Lesson: offer both in-process WASM and out-of-process hooks, with timeouts and fail-open/fail-closed policy per plugin.
- **Pingora**: Rust trait with callbacks for each phase (early request filter, request filter, upstream selection, upstream request filter, response filters, logging). Lesson: a small, well-named set of phases keeps extension simple.
- **Caddy**: Go modules compiled in with `xcaddy`; handler chain defined in config. Lesson: ecosystem grew quickly because modules are easy, but custom binaries complicate upgrades.
- **H2O**: handlers in C plus mruby scripting; shows lightweight embedding is possible.

What to take: Clodfa's stage model with requires/provides/cost is richer than all of these. Map phases to stages, run plugins in WASM with fuel/time/memory limits, declare cost, and let the optimiser order them. Provide fail-open vs fail-closed per stage.

## 6. TLS/ACME, HTTP/2, HTTP/3, observability, security record

- **TLS/ACME**: Caddy has built-in ACME with on-demand TLS, OCSP stapling, and managed renewal; Traefik also has ACME; Nginx/HAProxy rely on external clients (certbot, acme.sh) and reload. Take: built-in ACME (HTTP-01/TLS-ALPN-01, DNS-01 later), certificates stored in a state dir, renewal without restart, rate-limit-aware retries, staging mode. Use rustls (memory-safe) and session resumption/tickets with rotating keys (Pingora cites handshake savings via reuse and resumption).
- **HTTP/2**: Nginx and HAProxy were hit by Rapid Reset and earlier HPACK/flood issues (2019 "HTTP/2 Netflix findings"). Caddy/Go stdlib share the same protocol lessons. Take: frame budgets (section 2), header list size limits, no unbounded queues.
- **HTTP/3 / QUIC**: Caddy ships it by default; Nginx added it more recently; HAProxy supports QUIC; Envoy supports it (quiche). Cloudflare's quiche is Rust; `quinn` and `h3` crates exist. Take: enable it later but design the shield for UDP (amplification, address validation, Retry tokens, 0-RTT replay risks). Do not make HTTP/3 a v1 requirement.
- **Observability**: HAProxy (runtime API, stats page, very detailed logs with timing flags like termination state), Envoy (rich Prometheus metrics, tracing, access log formats, admin endpoint), Nginx (stub_status minimal; richer only in the paid edition), Varnish (varnishstat/varnishlog shared-memory log, VSL query language: excellent for debugging cache decisions), Caddy (structured JSON logs, Prometheus metrics). Take: Prometheus endpoint, structured JSON logs with a decision field (which stage decided and why), per-stage cost/hit counters feeding the profiler prototype, a ring-buffer "log of recent decisions" (varnishlog idea) that can be queried live.
- **Security track record**: Nginx (HTTP/2 and mp4 module memory bugs, DNS resolver overflow in 2021), Apache (mod_proxy request smuggling/SSRF bugs in 2.4.5x, path-traversal in 2.4.49, many module bugs), HAProxy (request smuggling and H2 parsing issues, e.g. 2021 header-handling bug), Envoy and Varnish (some request smuggling and DoS issues; Varnish had a 2023 H2 reset issue). Cloudflare cited memory safety when moving to Pingora. Rust removes one class (memory corruption) but not logic bugs: smuggling, parser differentials, resource exhaustion remain. Fuzz the parser (`cargo fuzz`), differential-test against other proxies, reject ambiguous framing, bound everything.

## 7. Things to avoid (design regrets)

1. Per-directory runtime config (`.htaccess`).
2. Native in-process plugins sharing server memory (Apache/Nginx modules), unless sandboxed.
3. Useful features only in a paid edition (Nginx Plus purge/metrics/active health checks; Varnish Enterprise persistence). Clodfa is MIT and free: keep purge, metrics and health checks in core.
4. Process-per-worker with per-process pools and counters (rate limits that multiply with worker count; poor connection reuse).
5. Unbounded queues and buffers (H2 outbound queues, cache waiting lists, header sets).
6. Config where order and inheritance silently change meaning (Nginx `if`, `add_header` inheritance, Apache `.htaccess` merge).
7. Cache keys and `Vary` left to chance; caching responses with cookies by accident.
8. VCL-style full programming language as the main interface: powerful but small sites cannot safely write it; Clodfa's declarative pipeline plus presets is better. Varnish also never did TLS in the open source core (needs a terminator); built-in TLS is mandatory for Clodfa.
9. Verbose all-purpose config (Envoy) that targets platform teams, not single-person hosts.
10. Blocking filesystem or DNS calls on the event loop (classic Nginx resolver/blocking IO pain). Use async resolver with caching and thread pool for disk.
11. Expecting the proxy alone to stop volumetric floods; document that bandwidth-level attacks need upstream filtering, and keep honest docs (rule 8).

## Licences (awareness)

Nginx BSD-2-Clause; Apache httpd Apache-2.0; Varnish Cache BSD-2-Clause (Varnish Enterprise is commercial); HAProxy GPLv2 for the community edition (library parts LGPL); Caddy Apache-2.0; Envoy Apache-2.0; Pingora Apache-2.0; Traefik MIT; H2O MIT; OpenResty BSD-2-Clause. Original code under MIT is compatible with all of these as long as no code is copied; GPL HAProxy is the one to be especially careful with, so read documentation only.

## Sources

- https://blog.cloudflare.com/how-we-built-pingora-the-proxy-that-connects-cloudflare-to-the-internet/
- https://blog.cloudflare.com/pingora-open-source
- https://github.com/cloudflare/pingora (docs/user_guide: phases, cache, graceful upgrade)
- https://nginx.org/en/docs/http/ngx_http_limit_req_module.html
- https://nginx.org/en/docs/http/ngx_http_proxy_module.html (proxy_cache_lock, use_stale)
- https://nginx.org/en/docs/control.html (reload, binary upgrade)
- https://httpd.apache.org/docs/2.4/mod/event.html
- https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html
- https://httpd.apache.org/docs/howto/htaccess.html (when not to use .htaccess)
- https://varnish-cache.org/docs/ (users guide: grace, bans, purging, vcl_hash, busy objects)
- https://www.haproxy.com/blog/introduction-to-haproxy-stick-tables
- https://docs.haproxy.org/ (seamless reload, tcp-request rules, timeouts)
- https://caddyserver.com/docs/automatic-https
- https://caddyserver.com/docs/api
- https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/intro/threading_model
- https://www.envoyproxy.io/docs/envoy/latest/configuration/operations/overload_manager/overload_manager
- https://github.com/proxy-wasm/spec
- https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack/
- https://nvd.nist.gov/vuln/detail/CVE-2023-44487
- https://openresty.org/en/ and https://github.com/openresty/lua-nginx-module (phases)
- https://doc.traefik.io/traefik/ and https://h2o.examp1e.net/
