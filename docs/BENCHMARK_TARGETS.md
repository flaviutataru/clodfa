# Benchmark targets vs Nginx

> **These are goals, not measurements.** The Rust server doesn't exist yet. This page says what Clodfa should achieve to be worth adopting, and how it will be measured, so contributors aim at the same thing and results can be checked honestly later.

## Method (when the Rust server exists)

- Same machine, same OS tuning, same backend app, same TLS settings; Nginx with the best config we and its community can produce (and `proxy_cache` + a separate search engine where those are compared); Apache 2.4 with the event MPM, also tuned.
- Load tools: `wrk2` / `h2load` for throughput and latency (report p50, p99, p99.9), plus an attack replay harness (HTTP flood, many-source flood, slowloris).
- Every result published with the exact configs and scripts in `bench/`, so anyone can reproduce or challenge it.

## Targets

| Scenario | What we measure | Nginx (baseline) | Clodfa target | Why it's realistic |
|---|---|---|---|---|
| Static files (small, hot) | req/s, p99 latency | baseline | **match** (within ±10%) | Nginx is already near the hardware limit here; sendfile + in-memory hot set should equal it, not crush it |
| Cache hit, dynamic page | req/s, p99 | Nginx + `proxy_cache` | **match or slightly better** | both answer from cache; the win is no separate cache to configure |
| **Real site mix** (dynamic pages, search, cache, static, realistic traffic) | req/s at equal p99 latency | best-tuned Nginx + `proxy_cache` + separate search engine | **1.3×** | built-in search and layered cache remove network hops; coalescing removes duplicate backend work |
| Same mix vs Apache | req/s at equal p99, memory per connection | Apache 2.4 event MPM, tuned | **clearly ahead** (Nginx-level or better) | event-driven, thread-per-core design |
| Cache stampede (1,000 clients, page just expired) | requests reaching the backend | up to 1,000 (without `proxy_cache_lock`) | **1** | request coalescing is built in and on by default |
| Backend overloaded or down | % of page views answered | errors / timeouts | **> 95%** answered | snapshots + grace mode serve the last good version |
| HTTP flood from a botnet (L7) | legit requests served | degrades sharply with default config | **> 90% of legit traffic served** | early-exit shield, proof-of-work, per-client limits |
| Flood of new sources | memory growth | config dependent | **flat** (bounded tables) | unknown clients cost nothing; every table is capped |
| Time from install to protected site | minutes | config by hand | **< 5 minutes** | one-command install, presets, config importer |
| Config needed for a typical site | lines | dozens | **0–10** | safe defaults + presets |

## What we will *not* claim

- Beating Nginx on raw static throughput: it's excellent there; parity is the honest goal. The 1.3× goal applies to the real-site mix, not to static files.
- Surviving a volumetric flood that saturates the network link: no single server can (see README "Scope, honestly").

## Today's numbers (Python reference, not comparable to Nginx)

Measured with `python bench/bench.py` on one core: ~1,000,000 shield decisions/s on normal traffic, ~16,000/s during a flood of new sources with no trust state created. These test the *logic*, not a web server.
