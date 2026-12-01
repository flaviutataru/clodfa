# Flood-mode benchmark: harness, rule, and Shed-only results (1 Dec 2026)

Worktree `/home/claude/wt-bench`, branch `r-bench` (based on 5289c6b), three local commits:
1. `8b62cad` scoring rule, committed before any number existed: `docs/reviews/2026-12-shield/FLOOD_BENCH_RULE.md`
2. `7f12093` harness, constants fixed before the full run: `rust/clodfa-shield/tests/flood_modes.rs`
3. `2c4d74a` dated amendment adding two scenarios (see "What went wrong")

Run: `cd rust && cargo test --release --test flood_modes -- --ignored --nocapture` (about 3 minutes). Three quick self-checks run in the normal suite (calm serves everyone, same seed gives identical metrics, budget on/off is distinguishable). Clippy and fmt clean.

## How it works

- Offline, fake clock, one seed, event queue driving `Shield::decide`. Both modes get identical arrival streams.
- Real traffic in every scenario: 5 new browser visitors per second from fresh addresses, 300 returning visitors with a pass (page + 5 assets every 30 s), 20 API clients, one crawler-like client.
- A real newcomer who gets the 503 reloads after 5, 15, 30 and 60 s, then gives up; a challenge takes 1 s to solve.
- The mode is set in one function, `configure(mode)`. Tiered returns `None` today with a marked `TODO(after merge of FloodMode)`: two lines to change. A third mode, `NoBudget`, is a control only.

## The rule (short form)

Per scenario, weighted mean of: newcomers admitted 40, median time to get in 10, returning visitors served 15, API served 10, bot requests kept from the origin 20, challenges issued 5. Tiered becomes the default only if it beats Shed by at least 3 points overall, lets no more than 10% (and 50 req/s) extra bot traffic reach the origin in any scenario, matches Shed in calm, and does not admit fewer newcomers when every bot claims to be a browser. A tie goes to Shed.

## What went wrong, and the amendment

On my six original scenarios Shed admitted 100% of newcomers everywhere. That is a flaw in my scenarios, not a finding: my "dumb" bots sent 20 req/s, got banned within about 20 s and stopped draining the budget, and solving bots never draw on it. The modes could not differ. Before any Tiered code existed I added two scenarios with bots that never solve but stay under their own limit (3000 bots, 8 req/s each), with weights fixed before running them. The harness prints both overall scores. **The coordinator should decide which set counts**; on the original six the outcome is a guaranteed tie, so Shed.

## Results on today's code

| Scenario | Mode | Newcomers in | API served | Bot req/s at origin | Challenges/s | Score |
|---|---|---|---|---|---|---|
| calm | Shed | 100% | 100% | 0 | 4 | 100.0 |
| dumb | Shed | 100% | 98.1% | 15 | 12 | 99.8 |
| adaptive | Shed | 100% | 98.1% | 0 | 27 | 99.8 |
| solving | Shed | 100% | 100% | 5,398 | 6 | 89.2 |
| mixed | Shed | 100% | 98.2% | 2,670 | 14 | 97.7 |
| long (1 h) | Shed | 100% (100% after) | 99.7% | 701 | 7 | 97.1 |
| polite | Shed | **59.5%** | **55.8%** | 258 | 233 | 78.6 |
| polite | NoBudget | 100% | 100% | 8,384 | 8,415 | 88.0 |
| polite-adaptive | Shed | **59.5%** | **55.8%** | 0 | 491 | 77.5 |
| polite-adaptive | NoBudget | 100% | 100% | 0 | 16,799 | 95.0 |

Overall: Shed 97.31 on the original six, 91.80 with the amendment. NoBudget control: 96.61 and 95.15.

Other measurements: returning visitors served 100% everywhere; median time to get in 1.0 s for those admitted; 2 to 4 million decisions/s single-threaded in flood scenarios; trust records 2,000 to 20,000 and group entries 3,400 to 19,900 (bounded by real visitors, not by bots).

## What these numbers say

- The budget costs nothing in calm and against dumb floods, and holds polite non-solvers to about 250 req/s at the origin.
- Its price appears only against polite bots: 40% of real newcomers and 44% of API requests are refused. This is where Tiered has room to win, and where the adaptive scenario will show whether bots can drain the reserved challenge budget.
- Neither mode can change the `solving` row: 5,398 bot req/s reach the origin either way. That is a separate problem (puzzle cost, per-pass limits).
- A weakness of my own rule: the no-budget control outscores Shed with the amendment, because the origin metric is a percentage and 8,384 req/s still counts as 65% protected. I left the rule unchanged; the absolute req/s column and decision rule 2 are the guard.

## Next

After the merge: change the two lines in `configure`, rerun, apply the decision rule as written.
