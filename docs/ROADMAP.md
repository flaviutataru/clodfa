# Clodfa roadmap

*29 November 2026.*

## Feature freeze

**The idea list is closed.** Everything below comes from the design already written (`docs/PROJECT.md`, `docs/CACHE.md`, `docs/POC_PLAN.md`, `docs/MUTUAL_AID.md`, `docs/DECENTRALIZED.md`, `docs/FUNDING.md`). Until v1.0 we only build what's here. New ideas are welcome, but they go into a GitHub issue labelled `idea`, not into this roadmap.

Each milestone ends with a usable release and clear exit criteria. Order matters: protect first, then speed, then ease, then search, then the extras.

---

## ✅ M0 — Foundations (done)

- Design documents, independent review and fixes
- Python reference: core pipeline engine and optimizer, shield (49 tests)
- Rust skeleton of the shield decision logic (25 tests)
- CI for Python and Rust, public repo, contributor docs, handoff document

---

## M1 — Proof of concept: page learning *(decision gate)*

- Follow `docs/POC_PLAN.md`: test site with labelled zones, learner, scorecard against a naive and a standard cache, then a real WordPress.
- **Exit:** scorecard published. If the learned cache beats the standard one by ≥ 15% with zero unsafe serves, the page-learning engine stays in M5; if not, only the cheap wins (parameter learning, TTLs, search extraction) stay.

## M2 — v0.1 "Protect a real site"

The first release someone can put in front of their server.

- Rust HTTP front calling the shield: reverse proxy to the upstream, challenge page with the browser solver, pass cookie, tiny 503
- Trust as a score and the trust circuit breaker (already in the Rust skeleton) wired in
- Persistent shared secret and state (bans, trust) across restarts and workers
- Hierarchical IPv6 limits (/64, /56, /48) and a budget for brand-new clients under load
- Verified crawlers (Googlebot, Bingbot…) never blocked by mistake
- Connection-level defenses: connection caps, slowloris, HTTP/2 rapid reset
- TLS with automatic certificates (ACME)
- Abuse-report drafts, evidence log
- Install script, systemd service, Docker image
- Nginx / HAProxy config generator as an alternative way to use the shield rules
- **Exit:** protects a test site during a replayed HTTP flood with > 90% of real visitors served; no crash or unbounded memory under fuzzing; documented install in under 5 minutes.

## M3 — v0.2 "Fast"

- Layered cache in Rust, following `docs/CACHE.md` build order: L0 static files + L1 memory with stale-while-revalidate and request coalescing; then normalized cache keys, never-cache rules, tags and purge API; then L2 shared cache (Redis-compatible) with the invalidation bus; then L3 snapshots under load (95% on / 80% off)
- Pluggable cache layers
- Benchmark harness against Nginx and Apache with published scripts (`docs/BENCHMARK_TARGETS.md`)
- **Exit:** cache stampede reaches the backend once; > 95% of page views answered with the backend down; first real benchmark numbers published, whatever they are.

## M4 — v0.3 "Easy"

- Web admin panel: local-only by default, 2FA, live dashboard, shield controls, cache and snapshot settings, self-tuning log with undo
- Visual pipeline profiler with heatmap and locked blocks (from `editor/prototype.html`)
- Presets (WordPress, static site…), zero-config safe defaults, plain-language errors
- Config importer: `clodfa import` for Nginx, Apache (.htaccess), Varnish, HAProxy, with dry-run
- Packages: `apt install clodfa`, `dnf install clodfa`; modular install (`--with shield,cache`, one package per module, unused modules not compiled)
- **Install website** for newcomers: a wizard where you pick your site type and modules, and get the config file plus **one command to copy** into your own server. The site never connects to your server and never asks for SSH keys. The install script is served only over HTTPS, signed, with its checksum shown.
- **Exit:** a newcomer goes from nothing to a protected site in under 5 minutes, tested with people who didn't write the code.

## M5 — v0.4 "Search and smart speed"

- Built-in real-time search: private index per install; sources: database table, files, served pages; change detection: replication stream, ping or poll
- Page-learning engine (if M1 passed): learned cache keys and TTLs, template/content split per URL and language
- Database proxy for query caching: separate process, off by default, never inside transactions
- Self-tuning: logged, reversible changes; never changes shield limits by itself
- **Exit:** search results in milliseconds on a 100k-page test site with no full re-index; the real-site mix reaches the **1.3× faster than best-tuned Nginx** target, or the gap is published honestly.

## M6 — v0.5 "Together"

- Mutual aid between servers (`share`), phase 1: signed manifests, capped donors, SRI for visitors, origin fallback
- Optional cloud auto-scaling (Hetzner, OVHcloud, Scaleway…): off by default, mandatory budget, scales only on cleared traffic
- Plugins in any language: WebAssembly sandbox and external hook
- Decentralized options: IPFS/DNSLink gateway, Tor onion service with PoW, then Nostr relay and Yggdrasil
- Stats without personal data; non-targeted ad serving
- **Exit:** a small site can be helped by a donor server during a spike without any unsafe serve.

## M7 — v1.0 "Solid"

- eBPF/XDP fast path for known-bad traffic, with a fallback where XDP isn't available
- Moving-target defense: per-install secrets (kept); protocol randomization decided from experiments
- External security audit; fuzzing in CI
- Full benchmark report against Nginx and Apache
- **Exit:** stable configuration format, upgrade path, documented security model.

---

## Parallel tracks (any time)

- **Funding:** open the Open Collective fund; label first `bounty` issues with clear acceptance criteria (`docs/FUNDING.md`)
- **Community:** good first issues, English translation of `docs/PROJECT.md`, launch posts once v0.1 works
- **Learning from existing servers:** [`LEARNING_FROM_SERVERS.md`](LEARNING_FROM_SERVERS.md), how Nginx, Apache, Varnish, HAProxy, Caddy, Envoy and Pingora solve the same problems; we study ideas and write our own code
