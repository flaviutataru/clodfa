<div align="center">

# Clodfa

**The self-hosted edge layer that protects, accelerates and lightens any web server.**

Open source · Self-hosted · Modular · Free

[Why](#why-clodfa) · [How it works](#how-it-works) · [Quick start](#quick-start) · [Modules](#modules) · [Roadmap](#roadmap) · [Contributing](#contributing)

</div>

---

> **Status: early stage (pre-alpha).** The pipeline engine and the core of the anti-DDoS shield work and are tested. Most other modules are designed but not built yet. Not ready for production — ideal for contributors.

## Why Clodfa?

Every night, somewhere, a small website goes down. A shop run by one person, a local association, an open source project's docs. Not because the site was bad, but because a botnet decided to knock on its door a million times, or a link went viral and the little server just couldn't keep up. Big companies pay for an army of machines to stand in front of them. Small ones are left alone.

Clodfa exists so they aren't. Small sites and small hosts face the same problems as big ones — attacks, slow pages, slow database search, traffic spikes — but without a DevOps team. Today the answer is either a closed commercial edge network, or gluing five tools together (proxy, cache, WAF, search engine, CDN) and maintaining them all.

Clodfa aims to be **one coherent, self-hosted layer** you put in front of your server:

- 🛡️ **Shield** — absorbs DDoS and abusive traffic, cheapest checks first.
- ⚡ **Speed** — layered caching, snapshots under load, self-learning static delivery.
- 🔎 **Search** — a built-in, real-time full-text index, no separate search cluster.
- 🧠 **Self-tuning** — learns your site's traffic and fixes weak configuration on its own.
- 🤝 **Mutual aid** — strong servers can lend spare capacity to weak sites and open source projects.
- 🧩 **Modular** — a tiny core; install only the modules you need.

## How it works

Everything in Clodfa is an **early-exit pipeline**: a request goes through a series of stages, cheap ones first. As soon as a stage can decide, the request exits; the expensive machinery only runs when the light checks couldn't decide.

```mermaid
flowchart LR
    R([Request]) --> B{Banned?}
    B -- yes --> X[Tiny 503 page]
    B -- no --> L{Over rate limit?}
    L -- yes --> X
    L -- no --> T{Trusted 7+ days?}
    T -- yes --> M[(Main server)]
    T -- no --> C{Browser with valid pass?}
    C -- no --> P[Light proof-of-work]
    C -- yes --> S[Scrubbing node] --> M
```

The **core engine** lets you declare each stage's inputs, outputs, cost and exit rate, checks that an ordering is valid, and finds the cheapest valid order automatically:

```text
$ python -m core optimize examples/shield_pipeline.yaml
Declared order: normalize_ip -> parse_request -> deep_inspection -> rate_limit -> challenge -> banlist -> trusted_fast_path  cost 449.616
Best order:     normalize_ip -> banlist -> trusted_fast_path -> rate_limit -> parse_request -> challenge -> deep_inspection  cost 104.514
Saving: 76.8% per request
```

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/flaviutataru/clodfa.git
cd clodfa
pip install pyyaml                                  # optional, for YAML pipelines
python -m unittest discover -s tests -t .           # run the test suite
python -m core check examples/shield_pipeline.yaml  # validate a pipeline
python -m core optimize examples/shield_pipeline.yaml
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
| `shield` | 🚧 Core working | 7-day trust, IPv6 /64 grouping, rate limiting, browser proof-of-work with per-browser pass, abuse-report drafts, memory-bounded under floods |
| `static` | 📐 Designed | Layered cache (in-process → Redis → app), request coalescing, grace mode, snapshots under load |
| `search` | 📐 Designed | Embedded real-time full-text index fed by your database, files or served pages |
| `stats` | 📐 Designed | Visitor counts with no personal data and no cookies (k-anonymity) |
| `ads` | 📐 Designed | Fast, non-targeted ad serving decided at the edge |
| `autoscale` | 📐 Designed | Spin up more shield/scrubbing instances under load |
| `share` | 📐 Designed | Mutual aid: lend capped capacity to other sites — [design](docs/MUTUAL_AID.md) |
| `dweb` | 🔬 Researched | IPFS/DNSLink gateway, Tor onion with PoW, Yggdrasil mesh, Nostr relay — [research](docs/DECENTRALIZED.md) |
| `admin` | 📐 Designed | Web administration panel: live dashboard, shield controls, cache/snapshot settings, search sources, self-tuning log with undo |
| `editor` | 📐 Designed | Visual drag-and-drop pipeline editor with a cost heatmap (part of the admin panel) |

## Principles

- **Every install is different inside.** Each server derives its own internal protocol, secrets and code paths from a private seed (moving-target defense), so an exploit built against one Clodfa server doesn't work on the next. Visitors see identical, correct behaviour everywhere.
- **Defend, never retaliate.** The shield passes, blocks, challenges or slows down. It never sends traffic back at a source address — attacking addresses usually belong to innocent infected machines or are spoofed.
- **Stay up for search engines.** Blocked requests get a tiny `503 + Retry-After`, so crawlers see "busy", not "gone".
- **Unknown visitors cost nothing.** No state is created until a client passes a check; every table is capped.
- **Trust is earned slowly, revoked instantly.**
- **Privacy by design.** Aggregates only, no tracking cookies, each install keeps its own private data.
- **Light enough to adopt.** A tool meant to save resources must be cheap to run.
- **Easy for beginners.** Safe defaults, presets, plain-language errors, one-command install, and a config importer so nobody has to rewrite their Nginx or Apache setup (planned).
- **Open to every language.** A fast, safe Rust core, with plugins you can write in any language.
- **Servers helping servers.** Those with spare power can lend it to those without.

## Performance (reference implementation)

The Python code is the reference implementation; the production server will be written in **Rust** (near-C speed with memory safety, which matters for software that faces attackers), with eBPF/XDP and io_uring.

| Benchmark (single core) | Result |
|---|---|
| Shield decisions, normal traffic | ~870,000 / s |
| Shield decisions, flood of new sources | ~17,000 / s, no trust state created |
| IP parsing (cached) | ~0.2 µs |

## Roadmap

- [x] Core pipeline engine and optimizer
- [x] Shield: trust store, rate limiter, proof-of-work challenge, evidence log, tiny 503
- [ ] Nginx / HAProxy config generator to protect a real server
- [ ] Signing shield: internal components only accept requests signed by the shield
- [ ] Moving-target defense: per-install seed for internal protocol, secrets, stage order and memory layout
- [ ] Proof of concept of the page-learning engine (template vs dynamic zones, per URL and language)
- [ ] Layered cache, request coalescing, grace mode, snapshots under load
- [ ] Real-time search module
- [ ] Database protocol proxy and page-template learning to speed up queries without code changes
- [ ] Self-tuning with logged, reversible changes
- [ ] Rust core (eBPF/XDP, io_uring, thread-per-core), with the Python suite as the specification
- [ ] Plugins in any language (WebAssembly sandbox or external hook)
- [ ] Config importer: migrate from Nginx, Apache, Varnish or HAProxy in one command
- [ ] Web administration panel (local-only by default, 2FA)
- [ ] Packages: `apt install clodfa` (Debian/Ubuntu), `dnf install clodfa` (CentOS/RHEL/Fedora), one-command script, Docker image

The full design (in French) is in [`docs/PROJECT.md`](docs/PROJECT.md).

## Contributing

Contributions are very welcome, especially on the shield, caching and the Rust fast path. See [CONTRIBUTING.md](CONTRIBUTING.md). Found a security issue? Please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

[MIT](LICENSE)
