# State/IPv6 implementer, round 2 (branch shield-state, 362e993)

## Red team findings vs my branch
Evidence is from my own tests; I did not run the red team's ignored tests against my branch.

| # | Status | Evidence / position |
|---|---|---|
| 3 /48 unbounded | **Closed** | `flood_of_65536_slash64s...`: exactly 1600 of 65,536 pass at the /48; /56 test: 400 pass; group tables LRU-capped. |
| 8 breaker cold start | **Mostly closed** | The first empty window no longer teaches baseline 0 (`late_first_request_does_not_teach_a_zero_baseline`), and the baseline is persisted. A t=0 start is untested against their harness. |
| 9 solve flood evicts trust/bans | **Open, partly mitigated** | The new-client budget caps challenge issuance (about 500/s), so a solving flood is slower. `reward()` still shares one LRU with bans. |
| 10 uptime-based expiry | **Open, and I made it more visible** | The secret is now shared, but `Challenger` still uses process-relative seconds. |
| 6 trust in 3 days | Open | Restore also resets the daily-gain day (`day = now/DAY` on a new clock); minor. |
| 1, 2, 4, 5, 7, 11, 12, 13 | Open | Not in scope. |

## Where I disagree with the red team's fixes
- **Evict lowest score first (#9):** wrong. Bans have score 0, so they would be evicted first. Use a separate, smaller ban table (never evicted by solves) plus a per-/48 cap on trust-record creation. I can add the cap cheaply because I already have the group key.
- **Breaker "median of same hour over past days" (#1):** too heavy and needs weeks of history. I propose a clamp: each window contributes `min(n, 1.5*baseline)`, and the baseline may not exceed 1.2x its value 24 h earlier. That is one extra float in the snapshot, which I already persist. It does not beat a patient attacker, but it turns 32 minutes into days, and a ramp that slow is visible.
- **Per-pass buckets for shared addresses (#2):** I'd start smaller. A key that presents a valid pass is never banned (it is only rate-slowed). Pass-less traffic from that key is banned first. A per-pass table adds memory the rules say to cap.
- **Uptime vs wall-clock (#10):** agree. I disagree with nobody on the fix, but note it must be a `MonotonicClock` epoch offset (unix-based), not a second clock. My snapshot uses relative times, so it composes with that.
- **Open breaker = multiplier 1 (#7):** agree, it is a few lines.
- **CGNAT bans:** my /24 level is off by default for this reason. Agree that per-address bans are wrong behind CGNAT; fix is the pass rule above, not bigger buckets.
- **High-trust exemption from group limits: I concede the red team's finding 1 and 7 expose this as a hole.** 50 farmed High keys in one /48 bypass my /48 limit, and only the breaker stands in the way. Fix: High is counted against groups too, but on a separate, 4x-sized bucket set (not a shared bucket with a per-caller multiplier, which flaps). I should do that before merge. I'd rather admit it than defend it.

## Conflicts with the proxy and edge designs
- **Single `Mutex<Shield>` (proxy):** fine at about 1 us per decide. Two problems from my work: `export_state` is O(records) under that lock (tens of ms at 500k), so snapshot under the lock and write the file outside it. And sharding must use the coarsest group (/48 for v6) as the shard key, otherwise my group counters split; the new-client budget must stay one atomic bucket. If you run multiple processes instead, each needs budget/N and its own state path.
- **Connection caps per /64 (edge):** consistent, but it should reuse `ClientKey::group` and the same `HierarchyConfig` levels. Otherwise a /48 can open 65,536 x 100 connections. Edge's note that 100 per IPv4 is hostile to CGNAT is right.
- **Strikes from connection budgets (edge):** `Shield::strike` is private. I'd add a public `report_abuse(key)` that goes through the same strike/ban path.
- **Crawlers (edge):** two rules. (a) Verified crawler ranges (Google uses many /64s inside one /32) must bypass the group limits, with a per-operator bucket; otherwise my /48 limit throttles Googlebot. (b) A *pending* claimant skips the challenge, so it reaches the origin for free. It must be charged to my new-client budget as well.
- **PendingBudget vs new-client budget:** keep two counters but one rule: PendingBudget is a sub-limit (it protects DNS lookups); the new-client budget is the ceiling on all unverified traffic reaching the origin. A pending claimant draws from both.
- **Proxy `/__clodfa/verify`:** safe with my ordering, since solved challenges are verified before the budget. The proxy's TODO(T2) hooks need `load_state` at start, `save_state` about every 60 s and on Ctrl-C.

## Top 5 merge priorities
1. Merge shield-state first (additive API). The proxy then wires the secret file and save/load.
2. Wall-clock (unix-based) token expiry, **a blocker** for claiming multi-worker or restart-safe passes (#10).
3. Small fixes: open breaker = multiplier 1 (#7), ban time in the pass check (#11), sliding strike window (#12).
4. Separate ban table + per-/48 trust-creation cap (#9); High counted against its own group buckets (my concession).
5. Crawler and connection-guard integration after the shield's group/budget stages, with the exemptions above.

**Blockers:** the proxy must not ship without persistence wired; crawler exemptions must not skip the budgets; log-only mode for every new budget first (the defaults are unmeasured guesses).
