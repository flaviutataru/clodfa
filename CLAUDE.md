# CLAUDE.md — handoff for Claude Code sessions

Read `docs/HANDOFF.md` first (state, rules, ordered task list, report format), then this file, then `docs/PROJECT.md` (the full design, in French), then the code.

## What Clodfa is

A self-hosted, open source edge layer that sits in front of any web server to protect it, speed it
up and cut its costs. One small core (early-exit pipeline engine) plus optional modules.

Priorities, in order:
1. **shield** (anti-DDoS) — the flagship.
2. Fast page and static delivery, layered caching, snapshots under load.
3. Built-in real-time text search, and speeding up database queries without touching app code.
4. Dead-simple setup: one-command install, zero config, presets, plain-language errors.

## Layout

```
core/       pipeline engine: Stage(requires/provides/cost/exit_rate), validation (green/red links,
            presence invariant, no cycles), expected cost, exact optimizer (DP over subsets)
shield/     trust.py (7-day trust, IPv6 /64 grouping, LRU-capped), ratelimit.py (LRU token bucket),
            challenge.py (stateless HMAC proof-of-work + per-browser pass tokens), evidence.py
            (abuse-report drafts), shield.py (decision pipeline)
examples/   shield_pipeline.yaml
tests/      unittest suite (49 tests)
docs/       PROJECT.md (design, French), DECENTRALIZED.md (dweb research), MUTUAL_AID.md (share)
bench/      reference benchmark (python bench/bench.py)
rust/       Cargo workspace; clodfa-shield = Rust port of the shield decision logic (25 tests);
            clodfa-proxy = HTTP/1.1 reverse proxy calling the shield (22 tests)
static/ search/ stats/ ads/ autoscale/ admin/ editor/ sdk/ dweb/ share/   planned modules (README stubs)
            docs/CACHE.md = full layered-cache design
```

## Run

```bash
pip install pyyaml
python -m unittest discover -s tests -t .
python -m core optimize examples/shield_pipeline.yaml
```

## Feature freeze

The idea list is closed until v1.0 (docs/ROADMAP.md). Build only what is designed; new ideas go into a
GitHub issue labelled `idea`.

## Decisions already made (keep them)

- The shield only **passes, blocks, challenges or slows down**. It never sends or redirects
  traffic at a source address, even an address identified as attacking: those are usually
  innocent infected machines or spoofed, and doing so is illegal in most countries. Detection by
  IP class/subnet is welcome; the reaction stays drop/tiny-page/tarpit.
- Blocked requests get a tiny `503 + Retry-After` page by default (SEO-safe: search engines see
  "busy", not "gone"); `block_mode: drop` is the alternative. Not an empty `200` page.
- Abuse reports are **drafts only**, reviewed and sent by a human.
- Unknown clients must cost no memory; every per-client table is capped (LRU).
- Trust: earned after 7 days, revoked instantly; strikes decay (`strike_window`). Planned (PROJECT.md §22):
  trust becomes a slowly rising, fast-falling score with graduated benefits; trusted clients keep a
  (higher) rate limit; a trust circuit breaker sends everyone back to normal checks when trusted
  traffic spikes far above its learned calm-period baseline.
- Privacy: stats and self-tuning work on aggregates only, no personal data, no cookies for
  tracking (the shield's pass cookie is functional, not tracking). Each install keeps its own
  private search index.
- Never cache or snapshot pages tied to a logged-in user, carts, forms.
- **The real server is written in Rust** (owner's decision). Python is the reference implementation:
  port module by module and keep the Python tests as the spec (same inputs, same decisions).
  Hot path: eBPF/XDP + io_uring, thread-per-core.
- Moving-target defense (PROJECT.md §19): each install has a private seed that randomizes internals
  only (internal protocol, secrets, cookie/token formats, order of equal-cost stages, memory
  layout). Visitor-facing behaviour must stay identical; seed stored for reproducible debugging;
  tests must pass across many seeds.
- Cloud auto-scaling (PROJECT.md §23): optional and OFF by default; activation requires a monthly budget
  cap and max servers; scale only on shield-cleared traffic, never attack traffic; gradual scale-up,
  auto scale-down, dry-run, every purchase logged; minimal-scope encrypted API token; providers as plugins.
- Plugins in any language via WebAssembly (proxy-wasm style) or an external hook; each plugin is a
  pipeline stage declaring requires/provides/cost.
- Packaging: .deb/apt (Debian/Ubuntu), .rpm/dnf (CentOS/RHEL/Fedora), one-command script, Docker.
- Config importer: `clodfa import` for Nginx, Apache (.htaccess), Varnish VCL, HAProxy; list what
  can't be converted, dry-run first.
- One repo, one core, modules in folders. License MIT.
- Install website (M4): a wizard that outputs a config file and one command to copy; it never connects
  to the user's server and never asks for SSH keys; script HTTPS-only, signed, checksum shown.

## Next steps (from docs/PROJECT.md §14 and §20)

0. FIRST: proof of concept of the page-learning engine — plan in docs/POC_PLAN.md (test site with
   labelled zones, learner, scorecard vs a standard cache, then WordPress; stop criteria included).
1. Nginx/HAProxy config generator so the shield can protect a real server.
2. Signing shield: HMAC fingerprint on every request it passes; internal parts reject unsigned
   requests; key rotation.
3. Layered cache (in-process → Redis → app) with request coalescing and grace mode; snapshots
   under load (95% on / 80% off, per-page "always" option).
4. Real-time search module (embedded Tantivy-style index; sources: DB table, files, served pages;
   change detection: replication stream / ping / poll).
5. Web admin panel (`admin`, PROJECT.md §17): local-only by default, 2FA, signed admin API.
6. Start the Rust core (`clodfa-rs/` or a Cargo workspace), porting core + shield first.
7. Later: DB protocol proxy, template/footprint learning per URL mask and language, self-tuning
   with logged, reversible changes, config importer, plugin system, apt/rpm packages.

## Review findings

An independent three-part review (29 Nov 2026) is summarized in docs/PROJECT.md §21: what was
fixed, and 12 open design questions (scope, IPv6 hierarchy, crawler verification, pre-decide()
attacks, persistent state, signing-shield design, page-learning risks, DB proxy, share SRI, admin
hardening, moving-target scope, production features). Read it before changing the shield.

## Conventions

- Keep the core tiny and modules optional; everything configurable by YAML.
- Every new behaviour gets tests; keep `python -m unittest discover -s tests -t .` green.
- Measure before optimizing (a simple benchmark script found the last bottlenecks).
