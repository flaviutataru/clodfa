# Clodfa — session handoff

*For any new working session (Claude Code in a terminal, on a server or a PC, or a human contributor). Read this file first, then `CLAUDE.md`, then `docs/PROJECT.md` (French). Technical content only.*

Last updated: 29 November 2026.

---

## 1. Start here (copy-paste prompt for a new Claude Code session)

```text
You are continuing work on Clodfa, an open source self-hosted edge server (anti-DDoS shield,
layered cache, built-in search) at https://github.com/flaviutataru/clodfa.

1. Read docs/HANDOFF.md, then CLAUDE.md, then docs/PROJECT.md (French) sections 12-23, and
   docs/LEARNING_FROM_SERVERS.md before designing T1/T2/T6 (how existing servers solve them).
2. Run both test suites and confirm they pass:
   python -m unittest discover -s tests -t .      (needs: pip install pyyaml)
   cd rust && cargo test && cargo clippy --all-targets
3. Take the first unchecked task in docs/HANDOFF.md section 5. Work on a branch, keep every
   test green, add tests for every behaviour you add.
4. Respect the non-negotiable rules in section 4.
5. When done, update section 5 (tick the task, add notes), commit, push the branch, and write a
   short report in the format of section 7.
```

---

## 2. What Clodfa is

A layer you put in front of any web server to **protect** it (shield), **speed it up** (layered cache, snapshots under load) and **search** it (built-in real-time index), self-hosted, free, MIT licence. Built as a tiny core plus optional modules; install only what you need. For every website, whatever its size or budget: people choose it because it's better (free, open source, all in one, running on their own server so their data stays theirs), not because it's cheaper.

Priorities, in order: **1. shield**, 2. speed (cache, snapshots), 3. search and query acceleration, 4. dead-simple setup.

---

## 3. Current state

| Area | State | Where |
|---|---|---|
| Core pipeline engine (stages with requires/provides/cost/exit rate, validation, exact optimizer, CLI) | ✅ Python, tested | `core/` |
| Shield, Python reference (trust store, rate limit, PoW challenge + pass cookie, evidence/report drafts, tiny 503, review fixes) | ✅ 49 tests | `shield/`, `tests/` |
| **Shield, Rust skeleton** (client keys, rate limit, trust **score**, trust **circuit breaker**, challenges, decision pipeline) | ✅ 25 tests, clippy clean, no networking yet | `rust/clodfa-shield/` |
| **Proxy** (HTTP/1.1 reverse proxy around the Rust shield: challenge page + verify endpoint + pass cookie, tiny 503, drop, trusted `X-Forwarded-For`, verified crawlers before the challenge, persistent secret/state with periodic and shutdown saves, SIGTERM, per-address connection caps, min data rate, YAML + CLI config) | ✅ 30 tests, clippy clean; no TLS/HTTP/2 yet | `rust/clodfa-proxy/` |
| Visual pipeline profiler (drag/reorder, heatmap) | 🧪 HTML prototype | `editor/prototype.html` |
| Layered cache design | 📐 | `docs/CACHE.md` |
| Proof-of-concept plan (page-learning engine) | 📐 | `docs/POC_PLAN.md` |
| Benchmark targets vs Nginx/Apache (goals, not measurements) | 📐 | `docs/BENCHMARK_TARGETS.md`, README |
| Mutual aid between servers, decentralized options, funding | 📐 | `docs/MUTUAL_AID.md`, `docs/DECENTRALIZED.md`, `docs/FUNDING.md` |
| Independent review: fixes done + 12 open questions | 📋 | `docs/PROJECT.md` §21 |
| CI (Python + Rust on every push) | ✅ | `.github/workflows/ci.yml` |

### Repo map
```
core/            Python pipeline engine          shield/        Python shield (reference = spec)
tests/           Python tests (49)               rust/          Cargo workspace (clodfa-shield, clodfa-proxy)
examples/        shield_pipeline.yaml            bench/         python bench/bench.py
editor/          profiler prototype              docs/          design docs (see table above)
static/ search/ stats/ ads/ autoscale/ admin/ sdk/ dweb/ share/   planned modules (README stubs)
```

---

## 4. Non-negotiable rules (decided; don't change without the owner)

1. **Defend, never retaliate.** The shield passes, blocks (tiny 503 or drop), challenges or slows down. It never sends or redirects traffic at a source address, even one identified as attacking (usually innocent infected machines or spoofed; illegal to attack back). Detection by IP class/subnet is fine; the reaction stays defensive.
2. **Abuse reports are drafts only**, reviewed and sent by a human.
3. **Unknown clients cost no memory**; every per-client table is capped (LRU).
4. **Trust makes things cheaper, never blind**: trusted clients keep a (higher) rate limit; non-browser clients never earn trust by themselves; a ban always wins; the trust baseline is learned only in calm periods.
5. **Never cache or snapshot** pages tied to a logged-in user, carts, forms, or responses with `Set-Cookie` / `private` / `no-store`.
6. **Privacy**: aggregates only in stats and self-tuning; no tracking cookies (the pass cookie is functional); each install keeps its own private data and search index.
7. **Optional features stay optional**: cloud auto-scaling is off by default and can't be enabled without a monthly budget cap; scales only on shield-cleared traffic.
8. **Honest docs**: planned features are marked planned; benchmark numbers are targets until measured with published scripts.
9. **The Rust server must match the Python reference** behaviour; the Python tests are the spec. Port behaviour, add Rust tests mirroring the Python ones.
10. **No personal information** in the repo (it's public). Don't add the project's name origin or personal details about anyone.

---

## 5. Task list (in order)

These are the next concrete tasks inside [`docs/ROADMAP.md`](ROADMAP.md) (milestones M1–M2). **Feature freeze:** don't add new features; new ideas go into a GitHub issue labelled `idea`.


- [ ] **T0. Proof of concept of the page-learning engine** — follow `docs/POC_PLAN.md` exactly (test site with labelled zones, learner, scorecard vs naive and standard caches, then WordPress). Put it in `poc/`. Report the scorecard and apply the stop/continue rule.
- [x] **T1. HTTP front for the Rust shield** (read the concurrency, zero-downtime reload and HTTP/2 sections of `LEARNING_FROM_SERVERS.md` first) — new crate `rust/clodfa-proxy`: accept HTTP/1.1 (hyper or similar), call `Shield::decide`, then: `Direct`/`Scrub` → reverse-proxy to a configured upstream; `Challenge` → serve a small page embedding the solver JS (see `shield/challenge.py` `BROWSER_JS`) that posts the nonce back and sets the pass cookie; `Tiny503` → `tiny_503()`; `Drop` → close. Handle `X-Forwarded-For` only from configured trusted proxies. Integration tests with a dummy upstream.
  *Done (Dec 2026):* tokio + hyper 1.x; shield behind one `Mutex` (decide never awaits; shard after T2); only GET/HEAD page loads are challenged; challenge page = 503 + strict CSP with a pure-JS SHA-256 solver (checked against Rust in Node); `TODO(T2)` hooks for `save_state`/`load_state` in `Server::run`. Not yet: TLS, HTTP/2, WebSocket, per-IP connection caps, listener hand-over reload. See `rust/clodfa-proxy/README.md`.
- [x] **T2. Persistent shared secret and state** — load the HMAC secret from a file (generate on first run, 0600); persist bans and trust scores across restarts (simple file or embedded store); same secret across workers. *Done: `secret.rs` (0600, refuses group/world-readable, race-free creation), `persist.rs` (versioned text file + checksum, atomic write, corrupt file = fresh start), `Shield::save_state/load_state`. Also fixed a breaker bug (first empty window taught a zero baseline).*
- [x] **T3. Hierarchical IPv6 limits** — counters at /64, /56, /48 (and later ASN), plus a global budget for brand-new clients under load (review §21.2 item 2). *Done: `HierarchyConfig` (configurable v6/v4 levels, IPv4 /24 off by default), new-client budget answering tiny 503 when empty. ASN level still to do.*
- [x] **S1–S7. Round-2 fixes** — from [`reviews/2026-12-shield-r2/VERDICT.md`](reviews/2026-12-shield-r2/VERDICT.md), in order: S1 pass revocation + pass-only mode + earned shared-address allowance (blocker); S2 restore /48 defaults + valid-pass group bucket (blocker); S3 absolute breaker ceiling (blocker); S4 cacheable solver.js + `challenge_bandwidth_mbit` + bytes-out metric, then re-run the flood benchmark with a reserve sweep; S5 mint challenges outside the lock; S6 `log_only` in YAML; S7 optional under-attack switch. Un-ignore the matching tests in `redteam_round3.rs` as each lands.
  *Done in round S (Dec 2026).* Shield (`s-shield`): S1 pass identity (strike and revoke the pass, persisted revoked list, `Decision::clear_pass`, shared-address allowance grows over days, `Request::conn_id` minting rule, hourly solve cap, pass-only mode instead of ban immunity); S2 /48 back to 400/1600 and /56 to 100/400 plus a separate 4x group bucket for valid-pass traffic; S3 breaker ceiling (2x the lowest weekly baseline of 30 days, optional `max_trusted_rps`). Proxy (`s-proxy`): S4 solver served as `/__clodfa/solver.<hash>.js` (2,400 B, immutable, SRI), challenge response ~980 B on the wire (was ~3.4 KB), `challenge_bandwidth_mbit` sizes `reserved_challenge`, bytes-out per kind on a loopback `stats_listen` page; S5 `Shield::decide_deferred` + `Minter` (lock hold per challenge 3.3 µs → ~0.5 µs); S6 `log_only` in YAML; S7 `under_attack: off|on|auto`, every switch logged. See [`reviews/2026-12-shield-r3/VERDICT.md`](reviews/2026-12-shield-r3/VERDICT.md).
- [ ] **U1–U5. Round-3 fixes** — from [`reviews/2026-12-shield-r3/VERDICT.md`](reviews/2026-12-shield-r3/VERDICT.md), in order: U1 solve cap and pass-only mode throttle instead of refusing, with a per-address challenge budget newcomers can always reach, `log_only` first (blocker, holes 1, 2, 4); U2 patient minting: allowance from distinct connections over distinct days, with decay (hole 3); U3 breaker ceiling anchored to the lowest weekly baseline ever recorded + setup asks for `max_trusted_rps` (hole 5); U4 `link_mbit` + `challenge_link_share` (default 0.2, max 0.5); U5 the red team pre-registers the round-4 run (Tiered 0.2, Auto 0.2 at 10/30/130 s, interface bytes incl. TLS, CGNAT griefing scenario with an 80% newcomer gate, 100 Mbit and 1 Gbit) before any U code. Un-ignore the matching tests in `redteam_round4.rs` as each lands.
- [ ] **R1–R9. Shield review fixes** *(done: R1–R9 and R8 (log-only in the proxy YAML, via S6); plus `flood_mode: shed|tiered` and `log_only`. Still open: red-team findings 5, 9, 12.)* — the agreed next tasks from [`reviews/2026-12-shield/VERDICT.md`](reviews/2026-12-shield/VERDICT.md). Un-`#[ignore]` the matching red-team test as each one is fixed.
- [x] **T4. Verified crawlers** — logic in `crawler.rs`; wired (R3, Dec 2026): `Request::crawler` (`CrawlerStatus` None/Pending/Verified) handled right after the ban check in `Shield::decide` (Verified: own bucket, no challenge, no group limits, no strike/ban/trust; Pending: the non-browser rate class, group limits and new-client budget, no strike/ban/challenge); DNS check split so an async resolver drives it (`rdns_candidates` → `conclude` → `record`); proxy classifies before `decide`, verifies in a background task (hickory), loads published range files from `crawler_ranges`. Range refresh is manual (cron + restart) for now.
- [x] **R7. Wiring** (Dec 2026) — secret from `state_dir` via `secret::load_or_create`, `load_state` at start, `save_state` every `save_interval_s` and after the shutdown drain (snapshot under the lock, write outside), SIGTERM + Ctrl-C, `ConnectionGuard` (trusted proxies exempt, 100 per address, never tightened under load), `ReadBudget` min data rate for headers and bodies. Not done: minting challenge tokens outside the lock (needs a decide API change; measure first).
  Original task: reverse-DNS + forward-confirm (and published ranges) for Googlebot, Bingbot etc.; never challenge or block verified crawlers by mistake, never give them trust automatically either.
- [ ] **T5. Config generator** — produce Nginx and HAProxy snippets from Clodfa's shield config so it can protect a real server before the Rust proxy is production-ready.
- [ ] **T6. Layered cache, step 1** — L0 static + L1 in-memory with stale-while-revalidate and request coalescing (`docs/CACHE.md` build order step 1), in Rust.
- [ ] **T7. Packaging skeleton** — one-command install script (HTTPS only, signed, checksum published), systemd unit, Docker image; Cargo features per module (`--features shield,cache`).
- [ ] Later: admin panel (§17), real-time search module (§15.2), DB proxy (§12.9, off by default), cloud auto-scaling (§23), eBPF/XDP fast path, config importer (§18.4), moving-target defense experiments (§19.4).

---

## 6. How to work

- **Tests first and always green**: `python -m unittest discover -s tests -t .` and `cd rust && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check`. CI runs the same.
- **Branches + pull requests** on GitHub (`flaviutataru/clodfa`); small, focused commits with clear messages.
- **Measure before optimizing**: put benchmark scripts in `bench/`, publish numbers with the script.
- **Update the docs you change**: README module table/roadmap, this file's section 3 and 5, `CLAUDE.md` if a decision changes.
- **Ask the owner** before anything irreversible or that changes a section 4 rule.

---

## 7. Report format (paste this back into the main conversation)

```text
Clodfa session report — <date>
Task: <T-number and name>
Branch / PR: <link>
Done: <3-6 bullet points>
Tests: Python <n> passing, Rust <n> passing, clippy clean: yes/no
Decisions made: <any>
Open questions for the owner: <any>
Next suggested task: <T-number>
```
