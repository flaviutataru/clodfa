# Shield review, December 2026 — verdict

Four parallel workstreams on the shield, each on its own branch, then a debate round where each read and attacked the others' work. Full reports in this folder: `redteam.md`, `proxy.md`, `state.md`, `edge.md` (round 1) and `*-round2.md` (debate).

| Workstream | Delivered | Merged |
|---|---|---|
| Red team | 13 findings, each demonstrated by an offline simulation (`rust/clodfa-shield/tests/redteam_*.rs`, `tests/test_redteam.py`). Tests showing a current weakness are `#[ignore]`d and turn into regression guards once fixed. | ✅ |
| T1 HTTP proxy | `rust/clodfa-proxy`: working HTTP/1.1 reverse proxy around the shield (challenge page, pass cookie, tiny 503, trusted-proxy XFF, smuggling guard, timeouts, YAML config, 22 tests). | ✅ |
| T2/T3 state and IPv6 | Persistent secret (0600) and state (atomic, versioned, corruption-safe), /56 and /48 group limits, global new-client budget; fixed a breaker cold-start bug. | ✅ |
| Edge defenses | `crawler.rs` (verified crawlers, rDNS + forward-confirm, published ranges), `conn.rs` (connection caps, min data rate), `h2budget.rs` (Rapid Reset, CONTINUATION, MadeYouReset budgets), `docs/EDGE_DEFENSES.md`. Logic only, not wired in yet. | ✅ |

After merge: 133 Rust tests pass (13 known-weakness tests ignored), Python suite green, clippy and fmt clean.

## Where the debate agreed (next tasks, in order)

1. **Wall-clock token expiry** *(all four; blocker)*. Challenge and pass expiry use process uptime, so once the persistent secret is wired in, a 24 h pass stays valid for days after a restart. Must be fixed before the proxy loads the persisted secret.
2. **Trust never bypasses limits** *(red team, state, proxy)*. High-trust clients must count against their own group buckets instead of skipping the /56 and /48 limits (farmed keys passed 56× the /48 budget), and when the trust breaker is open everyone falls back to multiplier 1.
3. **Crawler verification before the challenge** *(edge, proxy, state; blocker before any public deployment)*. Today the proxy challenges Googlebot and Bingbot with a 503. Verified crawlers skip the challenge and group limits, stay rate-limited, never earn trust; pending claimants draw on the shared new-client budget.
4. **Shared addresses (CGNAT, offices)** *(edge, red team, state)*. Treat a valid pass cookie as an identity with its own small bucket, charge strikes only to pass-less traffic, never ban an address showing many distinct valid passes; per-IP connection caps loose and log-only at first.
5. **Breaker baseline growth cap** *(red team, edge, state)*. Cap how fast the learned baseline can rise (per window and per day) so a slow ramp can't train it; simpler and safer than a median-of-past-days model.
6. **Headers are not a security signal** *(proxy, red team, edge)*. `is_browser` only chooses the response type; unverified non-browser clients get a lower rate class so skipping the puzzle isn't free.
7. **Wire it together** *(proxy, state)*. Secret, `load_state`/periodic `save_state`, SIGTERM handler; snapshot under the lock, write outside it; mint challenge tokens outside the lock. Then `ConnectionGuard` and the min-data-rate check in the proxy.
8. **Every new budget ships log-only first** *(edge, state)*: the defaults are unmeasured guesses.
9. **Align Rust with the Python reference** on trust timing (Rust grants the fast lane after about 72 h, Python after 7 days) and IPv6 zone ids.

## Open decision for the owner

**What do brand-new browsers get during a flood, once the new-client budget is empty?**
- *Tiny 503 for everyone new* (state, edge): cheapest, SEO-safe for short floods.
- *Tiered* (proxy, red team): non-browsers get the 503; browsers get a challenge from a small reserved budget, then the 503 only when that is empty too. The red team measured that the plain 503 also sheds real newcomers while bots that already solved a puzzle get through.

Coordinator recommendation: **tiered**, shipped log-only first.

## Kept as is

Defend, never retaliate; unknown clients cost no memory; bans survive floods; a single flooding source is capped and banned in about 20 s; passes are bound to their address group.
