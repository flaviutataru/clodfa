# Shield review, round 3 (December 2026) — verdict

**Question:** did round S (S1–S7, from [round 2](../2026-12-shield-r2/VERDICT.md)) close the three pass regressions and the breaker ramp, and with a lighter puzzle page and a bandwidth-sized reserve, should the default flood mode change?

**Method:** the red team pre-registered the round-S rule (`1a70d50`) before any S code existed: same eight seeded scenarios plus a ten-times polite flood, a bytes-out metric on a 100 Mbit link, and three hard constraints (H1 bandwidth no worse than allowed relative to Shed, H2 no more bot traffic at the origin, H3 no worse when calm). A challenger becomes the default only if it beats Shed by ≥ 3 points **and** passes H1–H3. Reports in this folder: `shield.md`, `proxy.md`, `bench.md` (+ `bench_run_merged.txt`, `gates_merged.txt`), and the debate: `shield-debate.md`, `proxy-debate.md`, `edge-debate.md`.

**Disclosure:** after a first validation run on pre-S code, the red team committed three corrections to its rule (`632f4c6`): a same-millisecond ordering bias in the harness, the ten-times scenario lengthened to 300 s, and H1 made relative to Shed. It already knew the Shed and Tiered-at-50/s numbers when it wrote them; no S code had been merged or seen. The harness charges 178 B per tiny 503 (the shield's `tiny_503()`); the proxy measured 172 B.

## Measured sizes

Challenge response 976 B on the wire (was ≈ 3,430 B); `solver.<hash>.js` 2,400 B, cached for a year; tiny 503 172 B.

## Result (100 Mbit link)

| Candidate | Score | vs Shed | H1 bandwidth | H2 origin | H3 calm |
|---|---|---|---|---|---|
| **Shed (default)** | **75.27** | | ok | ok | ok |
| Tiered, reserve sized to the full link | 83.71 | +8.44 | **broken** | ok | ok |
| Auto (under-attack switch, same reserve) | 82.99 | +7.71 | **broken** | ok | ok |

**Shed stays the default.** The challengers let far more newcomers in during polite floods (100% and 99.7% vs Shed's 35.0% and 27.1%) but, with the reserve sized to the whole link, puzzles alone used 90% and 119% of it. In the sweep, a 2,000/s reserve admitted 81% and 61% at about 50% of the link and missed H1 by 0.2 points. The ten-times flood needs 345% of the link with Shed's own 503s: no mode fits, it needs `block_mode: drop` or filtering upstream. The cacheable solver cut the worst Tiered case from 378% of the link to 119%. Visitors without JavaScript are served 0% in every candidate (new browsers are always challenged), so they do not separate the modes.

## Regression gates: all pass

| Gate | Before S | After S |
|---|---|---|
| Minting 8 or 50 passes on one fresh address | 8.0× one client | 0.1× (revoked) |
| Flooding with one valid pass for 1 h | pass still worked | pass revoked, source banned |
| 3 passes, then a pass-less flood | never banned | banned |
| Breaker ramp | 285× at 30 days, 5,266× at 60 | 2.0×, 4.0× |
| 300 real users in one /48 | 55% blocked | 0% |

## New holes found in S1–S3 (`redteam_round4.rs`, ignored tests)

1. **Solve cap locks real users out (high):** 300 people behind one address over 50 min: 60 get a pass, 240 are refused.
2. **Solve cap as a weapon (high):** one device solves 60 puzzles in 30 s; the next 50 newcomers behind that address are refused for the rest of the hour.
3. **Patient minting (high):** after five polite days with 8 passes a day, 76 req/s reach the origin (7.5× one client, no revocation).
4. **Pass-only mode locks newcomers out (medium):** after a 60 s pass-less flood from one device, 11 of 11 newcomers behind that address are refused for 55 min.
5. **Breaker ceiling ratchets (medium):** it doubles every 30 days (8× at 90 days, 64× at 180).

## What the debate agreed (shield, proxy, edge, red team)

1. **Per-address state throttles, it never refuses.** The solve cap and pass-only mode become slow-downs with a small per-address challenge budget that newcomers can always reach; the proxy counts solves per connection (`conn_id`). Both ship `log_only` first (the shield agent conceded S1 should have).
2. **Patient minting:** the shared-address allowance grows only with passes seen on distinct connections over distinct days and decays; revocation counts a pass's share of the address bucket, not just its own bucket.
3. **Breaker ceiling:** anchor to the lowest weekly baseline ever recorded (not a rolling 30 days) with a fixed multiple, and have setup ask for `max_trusted_rps`.
4. **Reserve as a share of the link:** `link_mbit` + `challenge_link_share` (default 0.2, refused above 0.5) replaces sizing to the full link; `challenge_bandwidth_mbit` stays as an override. The share covers only the extra puzzle bytes.
5. **Next pre-registered run (round 4):** challengers Tiered at 0.2 and Auto at 0.2 (Auto entry delays of 10, 30 and 130 s), Shed as baseline; H1 measured on interface bytes including TLS overhead; add a CGNAT scenario with a griefing device and a gate that newcomers behind a shared address get at least 80% of calm service; 100 Mbit and 1 Gbit links; rule frozen before the run, any harness change logged and dated.
6. Auto's ~2-minute engage delay is acceptable as a default; `under_attack: on` is documented for sites that know they are targeted.

## Status

Merged: S1–S7, the proxy hooks (`clear_pass` cookie removal, per-connection id), the benchmark harness and the round-4 red-team tests. Rust: 210 passed, 11 ignored (open findings), clippy and fmt clean; Python 56 OK.

**Still not production-ready:** holes 1, 2 and 4 can lock innocent people out and must be fixed (or shipped `log_only`) before any public deployment. Earlier open findings: the paced solving flood evicts trust and bans (finding 9), pulsed floods are never banned, puzzle cost.
