# Round S: S1, S2, S3 (branch s-shield, worktree /home/claude/wt-sshield)

## S1 pass identity
- Pass token is `{expires}.{id}.{sig}`; the id is 64 random bits covered by the signature (`Challenger::verify_pass_info` returns `PassInfo{id, expires}`).
- A pass over **its own** bucket is struck (3 strikes, same cooldown as address strikes) and revoked: bounded LRU (`max_revoked`, 100k), persisted (state format v3, unexpired entries only). The address is not struck for a pass's abuse. Collective overflow of the address's pass bucket only throttles (no strikes), so neighbours do not lose passes to someone else's traffic.
- `Decision::clear_pass` (additive): set for revoked, expired, forged or banned-epoch cookies; the proxy should delete the cookie and re-challenge (not yet used by the proxy; another agent owns it).
- Address allowance for pass traffic: `clamp(distinct recent passes, floor 2, cap)`, cap = floor + 2 per further active day, max 8. Day-one minting buys 2x, not 8x. Active days per address are persisted.
- `Request::conn_id: Option<u64>` (additive): a second different pass on one connection counts as minting (`minting_suspected`) and is not counted as a person.
- Puzzle solutions per address per hour capped (default 60; refused before verifying).
- Ban immunity replaced by **pass-only mode**: a shared address (>= 3 distinct passes in 10 min) hitting the strike threshold is not banned; its pass-less traffic gets the 503 for an hour (reason starts "banned: pass-less traffic of a shared address"), pass holders keep working.
## S2 group buckets
/48 back to 400/s burst 1600, /56 to 100/s burst 400. New `HierarchyConfig.pass_factor` (4x): requests carrying a valid pass use their own group tables; pass-less traffic keeps the strict budget; High trust keeps its own tables.
## S3 breaker ceiling
Baseline never exceeds `ceiling_factor` (2x) the lowest of the weekly baseline samples of the last 5 weeks (history and week progress persisted; downtime does not count as progress, so a restart can only tighten), nor optional `BreakerConfig::max_trusted_rps`. Legit growth beyond the ceiling trips the breaker (slower, not an outage).

## Red-team tests now passing (un-ignored)
redteam_round3: one_address_cannot_multiply_its_rate_by_minting_passes, flooding_with_a_valid_pass_is_eventually_banned, three_passes_do_not_buy_ban_immunity, breaker_baseline_is_anchored_over_weeks (2.0x at 30 days, 4.0x at 60), real_users_of_one_48_are_served (0% blocked at 100/300/1000 users). Still ignored: paced_solving_flood (finding 9), not in scope.
## Test changes (please check, none loosened silently)
- `one_ipv6_48_is_bounded_in_aggregate`: threshold is now the configured /48 budget (burst + rate x 5 s, +2%), plus a sanity bound that the default /48 budget is at most 50x one client. The old hard-coded 16x only held with the defaults I wrongly lowered. Measured 2,920 of a 3,600 budget.
- CGNAT test: users now have an established address (5 days of pass traffic) for the "<5% blocked" assertion, because the allowance deliberately does not grow on day one; a day-one run asserts only "never banned". Also pass solves spaced out (hourly solve cap), pass ttl 30 days.
- `pass_farm` tolerates the solve cap (attacker keeps the passes it could mint). Note: it floods at 1000 req/s, where every pass is revoked in seconds; my own `passes.rs` measures the paced case: 8 minted passes get 1,276 vs 540 for one (2.4x), and 2,160 vs 677 after 5 days of history.
- Breaker ramp test: 30-day assertion restored (2.0x ceiling).
- Added `tests/passes.rs` (12 tests: revocation across restart, clear_pass, conn_id, solve cap, ceiling, operator ceiling, weekly persistence).

## Open
- 1000 users behind one address on a fresh/established address still get 85% throttled (no ban): allowance max 8x. Raise `shared_addr_factor` for known CGNATs.
- Day-one CGNAT users are throttled to 2x collectively; pass strikes require a pass's own bucket, so they are not revoked.
- Persisted: revoked list, address days, breaker weekly. Not persisted: solve counters, pass-only state, minting state.
- Finding 9 (solving flood evicts trust/bans), 12, 5 untouched. Proxy must act on `clear_pass` and pass `conn_id`.
