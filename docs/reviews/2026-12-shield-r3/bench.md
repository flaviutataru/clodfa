# Round S: flood benchmark verdict, regression gates, audit of S1–S3 (1 Dec 2026)

Branch `s-bench` in `/home/claude/wt-sbench`, at `0d1fe4f` (pub S1–S7 merged; local only). Raw output: `debate3/bench_run_merged.txt`, `debate3/gates_merged.txt`.

## Disclosure on the rule

- `1a70d50`: round S rule (bytes out, candidates, hard constraints, gates), committed before any S code.
- **`632f4c6`: three corrections after my first validation run on pre-S code, still before any S code was merged or seen**: a same-millisecond ordering bias in the harness, the x10 scenario lengthened to 300 s, and H1 (bandwidth) made relative to Shed because Shed alone exceeded the link. I knew Shed and Tiered-at-50 numbers when writing them.
- After the merge only two things changed in the harness: measured sizes (976 B page, 2,400 B script) and the wiring of the reserve formula and Auto. The rule file was not edited.
- Auto is my copy of the proxy's switch (`attack.rs` rule and defaults) driving `set_flood_mode`; it was not run through the proxy. The harness charges 178 B per tiny 503 (the shield's `tiny_503()`); the proxy measured 172 B.

## Verdict by the rule: **Shed stays the default**

| Candidate (100 Mbit) | Overall | vs Shed | H1 bandwidth | H2 origin | H3 calm |
|---|---|---|---|---|---|
| Shed | 75.27 | | ok | ok | ok |
| Tiered-sized | 83.71 | +8.44 | **broken** | ok | ok |
| Auto | 82.99 | +7.71 | **broken** | ok | ok |

Both challengers clear the 3-point margin and are eliminated by H1. With the knob at the link size, challenges alone can fill the link:

| Scenario | Newcomers in: Shed / Tiered-sized / Auto | Shield bytes, mean % of link: same order |
|---|---|---|
| polite | 35.0% / 100% / 97.0% | 37 / 90 / 79 |
| polite-adaptive | 27.1% / 99.7% / 94.2% | 37 / 119 / 102 |
| polite-adaptive-x10 | 36.7% / 52.0% / 45.6% | 345 / 427 / 391 |
| adaptive (peak second) | 100% / 100% / 100% | 60 / 190 / 60 |

Auto engaged 130 s after each polite flood began and never in the other six scenarios.

What the owner should know beyond the mechanical result:
- Setting the knob to the full link was my pre-registered choice (S.1). The sweep suggests a smaller reserve keeps most of the gain: 2,000/s admits 81% and 61% of newcomers at 50% of the link (it misses H1 by 0.2 points); half the link admits 99% and 92% at 78%. A knob near 15–25% of the link deserves its own pre-registered run before Tiered or Auto is rejected for good.
- On 1 Gbit, Tiered-sized scores 86.59 but also breaks H1 in the x10 scenario (116% of the link).
- In x10, Shed's own tiny 503s need 345% of a 100 Mbit link. No mode fits; that flood needs `block_mode: drop` or upstream filtering.
- The cacheable solver matters: polite-adaptive under Tiered-sized costs 378% of the link with the old 3.4 KB page, 119% with the new one.
- No-JS visitors are served 0% in every candidate, calm included, because every new browser is always challenged. It does not separate the candidates; it is a standing cost (about 2% of newcomers in my model).
- API clients fare the same in all three (22–34% served in polite floods).

## Regression gates (rule S.5): all four pass

| Gate | Before | Now |
|---|---|---|
| Pass minting, 8 or 50 passes | 8.0x one client | 0.1x |
| Pass flood, 1 h | pass still works | revoked, source banned |
| Three passes then pass-less flood | never banned | banned |
| Breaker ramp | 285x at 30 days, 5,266x at 60 | 2.0x, 4.0x |

Also: 300 and 1,000 real users of one /48: 0% blocked (was 55% and 73%). Still open: paced solving flood evicts trust and bans; pulsed flood never banned; puzzle cost.

## New holes from S1–S3 (`tests/redteam_round4.rs`, 5 ignored tests)

1. **Solve cap locks real users out (high).** 300 people behind one address arriving over 50 minutes: 60 get a pass, 240 are refused.
2. **Solve cap as a weapon (high).** One device solves 60 puzzles in 30 s (about 1 s of CPU); the next 50 newcomers behind that address are all refused for the rest of the hour.
3. **Patient minting (high).** Five days of polite use with 8 passes a day (48 puzzles), then 76 req/s for 10 minutes: all 45,600 requests reach the origin, 7.5x one client, zero revocations. Gate 1 only covers fresh addresses.
4. **Pass-only mode locks newcomers out (medium).** After a 60 s pass-less flood from one device, 11 of 11 newcomers behind that address are refused over the next 55 minutes; pass holders keep working. Renewable by the attacker.
5. **Breaker ceiling ratchets (medium).** It doubles every 30 days: 8x at 90 days, 16x at 120, 64x at 180, zero trips. It passes my 60-day gate, which was too short.

Suggested fixes: scale the solve cap with distinct recent passes and let pass-only mode still issue challenges from a small per-address budget; cap an address's pass allowance by aggregate behaviour, not days seen; anchor the breaker ceiling to an all-time (slowly decaying) minimum.
