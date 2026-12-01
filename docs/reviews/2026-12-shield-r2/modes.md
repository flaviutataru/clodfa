# Round 3: flood modes + review fixes (branch r-modes, bf559df, worktree /home/claude/wt-modes)

## A) Flood modes
Public interface exactly as specified: `FloodMode { Shed (default), Tiered }`, `ShieldConfig.flood_mode`, `ShieldConfig.reserved_challenge: NewClientBudget` (default 50/s, burst 100). Both re-exported at the crate root; `NewClientBudget` is unchanged, so literals keep compiling.
- Shed: main budget empty -> tiny 503 for every new client.
- Tiered: main budget empty -> new browsers draw a challenge from `reserved_challenge`; new non-browsers and browsers beyond the reserve get the 503. Valid pass / solved challenge are verified before any budget (as before).
- `log_only: bool` lives on `ShieldConfig` (not on `NewClientBudget`, to keep that struct literal-compatible with the benchmark). It covers group limits, the new-client budget and the reserved budget. Counters in `ShieldStats`: `group_would_limit`, `new_client_would_shed`, `reserved_would_shed`; enforced counters `group_limited`, `new_client_shed`, `reserved_challenge_issued`, `reserved_challenge_shed`; also `pass_limited`, `shared_address_ban_skipped`.
- Proxy: YAML `flood_mode: shed|tiered` (default shed, plain-language error otherwise). `log_only` is NOT exposed in YAML (you asked for the small change only).

## B) Review fixes (VERDICT items)
1. Wall-clock expiry: `Clock::unix_ms()` (default SystemTime, `FakeClock::set_wall_ms` for tests); challenge/pass expiry use it. Pass signature includes the client's ban count (epoch). Red-team `pass_expiry_is_wall_clock_not_uptime` and `ban_invalidates_passes_issued_before_it` now pass (first one rewritten: the old version modelled uptime and wall time as one clock).
2. High trust is counted against its own group buckets (`HierarchyConfig.trusted_factor`, default 4x); with the breaker open, multiplier 1 for everyone. `open_breaker_puts_everyone_back_to_normal_limits` passes.
4. A valid pass is an identity: own bucket (`rate`/`burst`), plus an address-wide pass bucket (8x). Strikes only for pass-less traffic. An address with >= 3 distinct valid passes in 10 min (table: 16 per address, LRU-capped, earned entries only) is never banned. `users_behind_one_shared_address_are_not_banned` passes (rewritten so each user holds their own pass; one cookie shared by 100 users is not 100 users).
5. Breaker: a window teaches at most 1.5x baseline; baseline may rise at most 20% per day-long period. `breaker_baseline_cannot_be_ramped...` passes: end to end 3x in 2 hours instead of 1168x; breaker alone 2.07x in 3 days (four periods touched).
6. Unverified non-browsers: rate class 0.5. `skipping_the_puzzle_costs_something` passes.
9. High needs score 70 AND 7 days since first check AND 4 active days (ban restarts the clock). `trust_takes_about_a_week_to_earn` passes. IPv6 zone ids accepted and stripped like Python (strict: short plain zone, valid IPv6 only); Python red-team test updated to match.
Also un-ignored: `breaker_recovers_after_cold_start...` and `one_ipv6_48_is_bounded_in_aggregate`.

## Defaults chosen and why
- Default flood mode Shed (as instructed; data decides).
- /56 and /48 defaults lowered: /56 50/s burst 200, /48 150/s burst 600 (were 100/400 and 400/1600). Reason: the red team's own bound (a /48 must stay within 16x one client) failed at 40x; 15x passes. Trusted buckets are 4x of these.
- Non-browser 0.5, shared address factor 8, 3 passes in 10 min: judgment calls, unmeasured.
- A bucket can always hold one request (burst floor of 1), so rate classes below 1 never starve a client.
- Persist format bumped to version 2 (trust age and active days); old v1 files start fresh with the standard warning.

## Open issues
- Still ignored (not in this round): solving flood evicts trust/bans (#9 red team), strike window never bans pulsed floods (#12), puzzle cost (#5), plus measurement test.
- A ban count is lost if the record is evicted or the ban had expired before a restart; the old pass then revives. Needs the separate ban table.
- Daily cap is per period, not sliding: a ramp can take +20% at each period boundary.
- Group-limit defaults can throttle big legitimate /48s; run log_only first. Pass-bearing traffic is no longer limited by the per-address bucket, only by pass and address-pass buckets.
- The crawler agent's top-of-decide branch will need a hand merge: I moved pass verification and rate limiting up in `decide` and rewrote the middle.
Tests: cargo test all green (shield 79 unit + hierarchy 12 + modes 14 + state 14 + pipeline 6 + redteam 6/7/..., proxy 10+12), clippy -D warnings, fmt clean, Python 56 OK.
