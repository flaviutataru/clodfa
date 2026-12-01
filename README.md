<div align="center">

# Clodfa

**The free, self-hosted edge layer that protects, accelerates and searches any website.**

Open source · Self-hosted · Modular · Free

[Why](#why-clodfa) · [Join us](#-were-looking-for-contributors) · [How it works](#how-it-works) · [Goals vs Nginx](#goals-vs-nginx-targets-not-measurements) · [Quick start](#quick-start) · [Modules](#modules) · [Roadmap](#roadmap) · [Funding](#funding-donations-that-pay-contributors) · [Contributing](#contributing)

</div>

---

> **Status: early stage (pre-alpha).** The pipeline engine and the core of the anti-DDoS shield work and are tested. Most other modules are designed but not built yet. Not ready for production — ideal for contributors.

## Why Clodfa?

Every website eventually meets the same problems: a botnet knocking a million times, a link going viral, pages too slow for visitors and search engines, database search that crawls, and configuration nobody has time to get right. Today the answer is either a closed commercial edge network that sits between you and your visitors, or gluing five tools together (proxy, cache, WAF, search engine, CDN) and maintaining them all.

Clodfa wasn't born on a whiteboard: it started from real problems met over years of running hosting businesses and many websites, and every module answers one of them. It's meant for **every website, whatever its size or budget**: you choose it not because it's cheaper, but because it's better for you:

- **Free and open source** (MIT): no subscription, no lock-in, every line of code readable.
- **Yours**: it runs on your own server, so your traffic and your visitors' data never pass through a third party.
- **All in one**: protection, caching and search in one coherent tool instead of five.
- **Built to be the better choice**: aiming at 1.3× the speed of the best-tuned Nginx on real sites, and staying up when others fall over.

Clodfa aims to be **one coherent, self-hosted layer** you put in front of your server:

- 🛡️ **Shield** — absorbs DDoS and abusive traffic, cheapest checks first.
- ⚡ **Speed** *(planned)* — layered caching, snapshots under load, self-learning static delivery.
- 🔎 **Search** *(planned)* — a built-in, real-time full-text index, no separate search cluster.
- 🧠 **Self-tuning** *(planned)* — learns your site's traffic and fixes weak configuration on its own.
- 🤝 **Mutual aid** *(planned)* — servers can lend spare capacity to each other and to open source projects.
- 🧩 **Modular** — a tiny core; install only the modules you need.

## 🙌 We're looking for contributors

The design is ready and the first pieces work. The goal now is to **gather as many contributors as possible and build it fast**, so that every site can have it sooner. You don't need to know the whole project to help:

- **Rust developers** — the production server (core + shield first)
- **Networking and security people** — eBPF/XDP, TLS, attack testing, reviewing the shield
- **Web and caching experts** — the layered cache, the Nginx/HAProxy config importer
- **Front-end developers** — the admin panel and the visual pipeline profiler ([prototype](editor/prototype.html))
- **Writers and translators** — the design document is in French and needs an English version

Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the ordered task list in [`docs/HANDOFF.md`](docs/HANDOFF.md), pick an open question from [`docs/PROJECT.md` §21](docs/PROJECT.md), or help run the [proof of concept](docs/POC_PLAN.md). Paid bounties are planned: see [Funding](#funding-donations-that-pay-contributors).

## How it works

Everything in Clodfa is an **early-exit pipeline**: a request goes through a series of stages, cheap ones first. As soon as a stage can decide, the request exits; the expensive machinery only runs when the light checks couldn't decide.

```mermaid
flowchart LR
    R([Request]) --> B{Banned?}
    B -- yes --> X[Tiny 503 page]
    B -- no --> L{Over rate limit?}
    L -- yes --> X
    L -- no --> T{Trusted?}
    T -- yes --> M[(Main server)]
    T -- no --> C{Browser with valid pass?}
    C -- no --> P[Light proof-of-work]
    C -- yes --> S[Scrubbing node] --> M
    T -- non-browser client --> S
```

The **core engine** lets you declare each stage's inputs, outputs, cost and exit rate, checks that an ordering is valid, and finds the cheapest valid order automatically. Security-critical ordering is declared as a dependency (here, `trusted_fast_path` requires `rate_checked`, so even trusted clients stay rate limited):

```text
$ python -m core optimize examples/shield_pipeline.yaml
Declared order: normalize_ip -> parse_request -> deep_inspection -> rate_limit -> challenge -> banlist -> trusted_fast_path  cost 449.616
Best order:     normalize_ip -> banlist -> rate_limit -> trusted_fast_path -> parse_request -> challenge -> deep_inspection  cost 105.024
Saving: 76.6% per request
```

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/flaviutataru/clodfa.git
cd clodfa
pip install pyyaml                                  # needed for YAML pipelines and the test suite
python -m unittest discover -s tests -t .           # run the test suite
python -m core check examples/shield_pipeline.yaml  # validate a pipeline
python -m core optimize examples/shield_pipeline.yaml
cd rust && cargo test                               # Rust shield skeleton
```

Using the shield from Python:

```python
from shield import Shield, Action, TINY_503

shield = Shield()
d = shield.decide("203.0.113.7", method="GET", path="/", is_browser=True)

if d.action is Action.CHALLENGE:
    ...  # send the light proof-of-work page with d.challenge_token
elif d.action is Action.TINY:
    ...  # send TINY_503 (a few bytes, SEO-safe)
```

## Modules

| Module | Status | What it does |
|---|---|---|
| `core` | ✅ Working | Pipeline declaration, validation (green/red links, presence, no cycles), cost model, exact optimizer |
| `shield` | 🚧 Core working (Python reference + Rust: decision logic, persistent state, IPv6 /48 limits, crawler and connection-defense modules, and a working [HTTP proxy](rust/clodfa-proxy)); reviews: [Dec 2026](docs/reviews/2026-12-shield/VERDICT.md), [round 2](docs/reviews/2026-12-shield-r2/VERDICT.md), [round 3](docs/reviews/2026-12-shield-r3/VERDICT.md) | Trust earned over 7 days of activity, IPv6 /64 grouping, rate limiting (one strike per burst), browser proof-of-work with a signed pass cookie, non-browser clients never trusted, abuse-report drafts, memory-bounded under floods |
| `static` | 📐 Designed | Layered cache (static files → in-process → Redis → snapshots → app), request coalescing, grace mode — [design](docs/CACHE.md) |
| `search` | 📐 Designed | Embedded real-time full-text index fed by your database, files or served pages |
| `stats` | 📐 Designed | Visitor counts with no personal data and no cookies (k-anonymity) |
| `ads` | 📐 Designed | Fast, non-targeted ad serving decided at the edge |
| `autoscale` | 📐 Designed | Optional: rent and release servers through cloud APIs (Hetzner, OVHcloud, Scaleway…) under load, scaling only on traffic the shield cleared, with a mandatory budget cap; off by default |
| `share` | 📐 Designed | Mutual aid: lend capped capacity to other sites — [design](docs/MUTUAL_AID.md) |
| `dweb` | 🔬 Researched | IPFS/DNSLink gateway, Tor onion with PoW, Yggdrasil mesh, Nostr relay — [research](docs/DECENTRALIZED.md) |
| `admin` | 📐 Designed | Web administration panel: live dashboard, shield controls, cache/snapshot settings, search sources, self-tuning log with undo |
| `editor` | 🧪 Prototype | Visual drag-and-drop pipeline profiler with a cost heatmap (part of the admin panel) — try [`editor/prototype.html`](editor/prototype.html) |

## Principles

- **Every install is different inside** *(planned)*. Each server derives its own secrets and internals from a private seed (moving-target defense), so an exploit tuned to one server's internals doesn't transfer as-is to the next. It raises the cost of attacks; it never replaces correct code. Visitors see identical, correct behaviour everywhere.
- **Defend, never retaliate.** The shield passes, blocks, challenges or slows down. It never sends traffic back at a source address — attacking addresses usually belong to innocent infected machines or are spoofed.
- **Stay up for search engines.** Blocked requests get a tiny `503 + Retry-After`, so crawlers see "busy", not "gone".
- **Unknown visitors cost nothing.** No state is created until a client passes a check; every table is capped.
- **Trust is earned slowly, revoked instantly.**
- **Privacy by design.** Aggregates only, no tracking cookies, each install keeps its own private data.
- **Light enough to adopt.** A tool meant to save resources must be cheap to run.
- **Easy for beginners.** Safe defaults, presets, plain-language errors, one-command install, and a config importer so nobody has to rewrite their Nginx or Apache setup (planned).
- **Open to every language** *(planned)*. A fast, safe Rust core, with plugins you can write in any language.
- **Servers helping servers** *(planned)*. Those with spare power can lend it to those without.

## Scope, honestly

Clodfa defends at the application layer (HTTP floods, abusive bots, scraping) and against modest network floods. No single self-hosted server can absorb a volumetric attack that saturates its uplink: for that you still need protection from your hosting provider or upstream network. Keep your origin server firewalled so that only Clodfa can reach it.

## Goals vs Nginx (targets, not measurements)

What the future Rust server should achieve to be worth switching to. Nothing here is measured yet; the real comparison will be run on identical machines with published scripts.

| Scenario | Apache (tuned, event MPM) | Nginx (best tuned) | Clodfa target |
|---|---|---|---|
| Static files | slower than Nginx | baseline | **match Nginx** (±10%), so ahead of Apache |
| Real site: dynamic pages + search + cache together | baseline | best setup (Nginx + `proxy_cache` + separate search engine) | **1.3× faster than best-tuned Nginx** (requests/s at the same p99 latency) |
| 1,000 visitors hit a page that just expired | up to 1,000 backend requests | up to 1,000 (without `proxy_cache_lock`) | **1** |
| Backend down or overloaded | errors | errors / stale if configured | **> 95%** of page views still answered |
| HTTP flood from a botnet | degrades sharply | degrades sharply | **> 90%** of real visitors served |
| Flood of new attacking sources | memory grows | depends on config | memory stays **flat** |
| From install to protected site | manual configuration | manual configuration | **< 5 minutes** |

Static files are served the same way everywhere, so parity is the honest goal there. The 1.3× goal is for a real site, where built-in search, layered caching and request coalescing remove the extra hops a classic stack needs.

We won't claim to beat Nginx on raw static speed, or to survive a flood that saturates the network link. Method and details: [`docs/BENCHMARK_TARGETS.md`](docs/BENCHMARK_TARGETS.md).

## Performance (reference implementation)

The Python code is the reference implementation; the production server will be written in **Rust** (near-C speed with memory safety, which matters for software that faces attackers), with eBPF/XDP and io_uring.

| Benchmark (single core) | Result |
|---|---|
| Shield decisions, normal traffic | ~1,000,000 / s |
| Shield decisions, flood of new sources | ~16,000 / s, no trust state created |
| IP parsing (cached) | ~0.2 µs |

Reproduce with `python bench/bench.py`.

## Roadmap

**Feature freeze:** the idea list is closed; until v1.0 we build only what's already designed. Full plan with exit criteria: [`docs/ROADMAP.md`](docs/ROADMAP.md).

- [x] **M0 Foundations** — design, review, Python reference (core + shield), Rust shield skeleton, CI
- [ ] **M1 Proof of concept** — page-learning engine vs a standard cache ([plan](docs/POC_PLAN.md)), decision gate
- [ ] **M2 v0.1 Protect a real site** — Rust HTTP front + shield, persistent state, IPv6 hierarchy, verified crawlers, connection-level defenses, ACME, install script
- [ ] **M3 v0.2 Fast** — layered cache, coalescing, snapshots under load, real benchmarks vs Nginx and Apache
- [ ] **M4 v0.3 Easy** — admin panel, visual profiler, presets, config importer, apt/dnf packages, modular install, install website wizard
- [ ] **M5 v0.4 Search** — real-time search, page learning (if M1 passes), optional DB proxy, self-tuning
- [ ] **M6 v0.5 Together** — mutual aid, optional cloud auto-scaling, plugins in any language, decentralized options
- [ ] **M7 v1.0 Solid** — eBPF/XDP fast path, security audit, full benchmark report

Design documents: [`docs/PROJECT.md`](docs/PROJECT.md) (full design, in French; section 21 lists the open review findings), [`docs/CACHE.md`](docs/CACHE.md), [`docs/MUTUAL_AID.md`](docs/MUTUAL_AID.md), [`docs/DECENTRALIZED.md`](docs/DECENTRALIZED.md), [`docs/LEARNING_FROM_SERVERS.md`](docs/LEARNING_FROM_SERVERS.md) (what we learn from Nginx, Apache, Varnish, HAProxy, Caddy, Envoy, Pingora).

## Funding: donations that pay contributors

Good developers deserve to be paid, even on a free project. Clodfa's rule: **donations never go to a person.** They go to a public fund, and contributors are paid from it for the work they deliver.

- 💶 **Where donations go:** an [Open Collective](https://opencollective.com) fund held by a non-profit fiscal host. Every donation and every payment is public.
- 🎯 **Bounties:** specific issues carry a price, set in public *before* work starts. Whoever delivers the merged fix gets paid.
- 🧱 **Bigger work:** larger pieces (like the Rust core) are agreed in a public issue, then paid from the fund once merged.
- ⚖️ **Fair rules:** payment follows merged, reviewed work; nobody approves their own payment; a yearly public report shows money in, money out, and what it built.
- 🙋 **Unpaid help is just as welcome.** Funding is a bonus for those who need it, not a ticket to participate.

*Status: the fund isn't open yet.* Details in [`docs/FUNDING.md`](docs/FUNDING.md).

## Contributing

Contributions are very welcome, especially on the shield, caching and the Rust fast path. See [CONTRIBUTING.md](CONTRIBUTING.md). Found a security issue? Please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

[MIT](LICENSE)
