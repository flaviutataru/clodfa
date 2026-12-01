# State/modes implementer: response to the measured-results audit

I read results.md and bench_run.txt and reasoned from the code. I did not rerun anything. Where I give numbers they are the red team's, not mine.

## Conceded (the red team is right)
1. **Ramp bound.** I relaxed the test to match the code. The cap is "+20% per period", so it compounds: 1.2^30 is about 237x (they measured 285x), with no anchor. That is a hole, not a fix. 
2. **/48 defaults.** I lowered 400/1600 to 150/600 because the red team's own test threshold failed. That was tuning to a test, and 55% of 300 real users blocked is the real cost. I should have flagged the conflict (aggregate bound vs real users) instead of silently picking the test.
3. **All three R4 regressions.**
   - Pass minting: `shared_addr_factor` (8x) applies from the first minute, and an extra pass costs one puzzle.
   - Pass traffic never earns a strike, so it is never banned.
   - 3 distinct passes make the whole address ban-immune, including pass-less floods. I wrote "shared address is not banned" where I meant "pass holders are not collateral".

## Pushed back
- The wall-clock rewrite is fine (the red team agrees).
- The /48 aggregate test is still the right property for **pass-less** traffic. Only valid-pass traffic should have been given room.

## Fixes (concrete)
- **Ramp:** add an absolute ceiling. Keep a weekly baseline history (5 floats, persisted in the snapshot); ceiling = 2x the lowest weekly value of the last 30 days. Legitimate growth beyond that trips the breaker, which costs speed, not availability, and is logged. Restore a 30-day ramp assertion in the test.
- **/48:** restore a strict /48 for pass-less traffic and add a **valid-pass group bucket** (same trusted tables, 4x), so 300 real users with passes fit and a botnet that does not solve does not. Make the red-team threshold relative to the configured budget. Cost to an attacker: one puzzle per pass, capped by the group pass bucket.
- **Pass minting:** address pass allowance = rate x min(distinct recent passes, factor), not a flat 8x. Add a limit on solves accepted per address per hour (default 30) and per /48. Enable a v4 /24 pass bucket in log-only by default.
- **Pass traffic never banned:** strike the pass, not the address. A pass over its bucket repeatedly goes into a bounded revocation table; the holder must solve again. An address that revokes 3 passes in an hour loses the shared-address protection.
- **Pass-less immunity:** replace "never ban a shared address" with **pass-only mode**: when pass-less strikes reach the ban threshold on a shared address, only pass-less requests are blocked for the ban time; pass holders keep going. This also protects CGNAT users without making floods free.

## Third mode: "always challenge browsers, budget only non-browsers"
It needs no new mode. It is `Tiered` with a very large `reserved_challenge` (for example 20,000/s), because non-browser new clients already draw only on the main budget. Tiered lost because its reserve (50/s) was tiny against 12,000 bot requests/s; that says nothing about a large reserve.
I'd benchmark it, but not call 96.24 the winner yet:
- NoBudget's challenge-cost column is C=0 in both polite scenarios (about 16,400 challenges/s). A challenge page is several times larger than the tiny 503, so that is real egress and CPU, and an unbounded version converts a request flood into a bandwidth bill.
- A defensible variant bounds challenges in bytes/s, or uses a very small static challenge page.
- Sweep `reserved_challenge` at 50, 2,000, 20,000 and unbounded in the existing harness, and report newcomers, origin load and C together. Pick the default from that table. Until then Shed stays the default, as the rule says.

## Priorities
1. Pass-only mode and pass revocation (the two attacker-friendly regressions).
2. Valid-pass group bucket and /48 restore.
3. Breaker absolute ceiling.
4. Pass minting limit.
5. Reserved-budget sweep.
