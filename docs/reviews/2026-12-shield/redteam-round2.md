# Red team, round 2 (1 Dec 2026)

Method: my `redteam_*.rs` suite re-run on a scratch copy of `shield-state` (362e993); new simulations in `debate/redteam_round2_sim.rs` (state) and a `ConnectionGuard` run on a scratch copy of `shield-edge`. Proxy and crawler points are from reading the code, not from a run. No worktree was modified.

## My 13 findings against the other branches

| # | Finding | Status | Evidence |
|---|---|---|---|
| 1 | Breaker baseline ramp | **Open, slightly worse** | state re-run: still 1168x in 32 min, 0 trips. The ramped baseline is now saved and restored |
| 2 | Shared address banned | **Open, worse with edge** | state re-run identical (10 users banned after 227 s). Edge adds a second penalty, see below |
| 3 | No limit above /64 | **Partly closed (state)** | 4096 /64s: 204,800 -> 2,960 passed (592 req/s). Bypass below; IPv4 has no group level by default |
| 4 | Puzzle optional | **Open** | 600 vs 600 on state. Proxy makes it one header: omit `Accept: text/html` |
| 5 | Puzzle nearly free | Open | unchanged |
| 6 | Fast lane in 3 days | Open | state: 72.00 h |
| 7 | Open breaker keeps 4x | Open | state: 2400 of 2400 |
| 8 | Breaker cold start | **Closed (state)** | open 0 of 1440 min, baseline 1000 |
| 9 | Solving flood evicts trust and bans | Open | state, paced at 100 new /64s per second under every budget: both gone in 10 s |
| 10 | Token expiry on uptime | **Open and now live** | state persists the secret; proxy uses `MonotonicClock`. Re-run: 24 h pass valid 10 days after restart |
| 11 | Old pass valid after ban | Open | unchanged |
| 12 | Two strikes per window never ban | Open | unchanged |
| 13 | Python/Rust drift | Wider | hierarchy, budget, persistence exist only in Rust |

## Attacks on the new designs

**State: High trust skips group limits.** I farmed 1024 /64s of one /48 (5 requests a day each), then struck: 112,348 of 204,800 passed = 22,469 req/s against a /48 budget of 400 req/s (56x), and my farming was sloppy (part of it hit the /56 limit). Combined with findings 6 and 7 the hierarchy lasts three days. I disagree with the exemption: High should get a larger share of the group bucket, not leave it.

**State: the new-client budget punishes the wrong people.** "New" means "no trust record", and only a solved puzzle creates one. So:
- 5000 bots that each solved one puzzle: 50,000 req/s reach the origin, budget never consulted.
- Bots that solve nothing are capped (about 550 req/s reach the origin: that part works), but honest clients that cannot solve (APIs, webhooks, feeds, unverified crawlers) share that class forever. With 100 bots at 10 req/s: newcomers offered a puzzle 36 of 400, new API clients served 36 of 400; with 1000 bots, 3 of 400. My event ordering favours the bots somewhat; expect roughly 50% and 10% at best.
- I disagree with "503 instead of a challenge". The challenge is the only exit for a real newcomer and costs 3.8 µs. Reserve a share of the budget for issuing challenges and shed unverified non-browser traffic first.

**Proxy.**
- `is_browser`: the comment "lying gains nothing" is wrong. Lying skips the puzzle at the same rate (finding 4), and since `Direct` and `Scrub` are forwarded identically, trust and the breaker currently change nothing at the origin.
- One `Mutex<Shield>`: the first-contact path measured 3.8 µs, so about 260,000 decisions/s for the whole machine under an unknown-client flood, whatever the core count.
- `X-Forwarded-For` walk looks correct. One gap: a trusted proxy that sends no XFF makes its own address the client key, which can then be struck and banned (whole site down). Never strike a trusted-proxy address; log a config error.
- Only a global connection cap: one address can hold every slot.

**Edge.**
- `rdns_suffixes` includes `googleusercontent.com`. Google Cloud customer VMs have forward-confirmed names under that domain (from memory: `*.bc.googleusercontent.com`; re-check). Anyone renting a VM would be "Verified": no challenge, no ban. Restrict to the documented fetcher sub-domain or to published ranges only.
- `PendingBudget`: a fake-Googlebot flood from more than 1000 addresses churns the pending queue, so a real crawler on an unlisted address is never verified. Low while range files are fresh.
- `ConnectionGuard` vs shared addresses: an attacker holding 16,000 idle connections from 160 addresses triggers pressure mode; a CGNAT address with 50 users (6 connections each) then gets 20 accepted, 280 refused. And 11 failed handshakes from one user put the whole shared address in the 60 s penalty box. Edge's own gap 4 says this; the defaults still ship it.

## Top 5 merge priorities

1. Wall-clock expiry for challenge and pass tokens (pass `now_s` from the system clock to the challenger only; the monotonic clock stays for everything else).
2. Remove the High exemption from group limits and apply multiplier 1 when the breaker is open.
3. Baseline: cap growth per day and learn from a slow reference before it is persisted.
4. Shared addresses: per-pass buckets at HTTP level, and no ban or penalty box on an address showing many valid passes; ship connection caps log-only.
5. Redefine the new-client budget around "unverified request", with a reserved challenge share.

## Blockers

- **Do not wire the persistent secret into the proxy before priority 1.** With both merged, every restart extends old passes by the previous uptime.
- **Do not wire the crawler verifier with the `googleusercontent.com` suffix** until checked against Google's page.
