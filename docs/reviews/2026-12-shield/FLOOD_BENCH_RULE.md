# Flood-mode benchmark: scoring rule (written and committed before any result)

Question: when the new-client budget is empty, which behaviour is the default?
- **Shed**: every new client gets the tiny 503.
- **Tiered**: new non-browsers get the tiny 503; new browsers get a challenge from a small
  `reserved_challenge` budget, then the tiny 503 when that is empty too.

Harness: `rust/clodfa-shield/tests/flood_modes.rs` (offline, fake clock, seeded traffic; the same
seed and the same arrival streams for both modes). This file is committed *before* the harness
produces any number, and must not be edited afterwards except to fix a typo. If the rule turns
out to be wrong, say so in the report and add a dated section below; do not rewrite it.

## Scenarios and their weight

| Id | Scenario | Weight |
|---|---|---|
| calm | Normal day, no attack (5 min) | 10 |
| dumb | Bots that never solve; half claim to be a browser, half do not | 15 |
| adaptive | Bots that never solve and ALL claim to be a browser (the attacker reads the source and aims at the reserved challenge budget) | 20 |
| solving | Each bot solves one puzzle, then floods with its pass | 15 |
| mixed | Dumb + solving bots together | 25 |
| long | One hour of the mixed flood, then 5 calm minutes (recovery) | 15 |

Real traffic present in every scenario: new browser visitors (5 per second, each from a fresh
address), 300 returning visitors holding a valid pass, 20 API clients and one crawler-like client
(non-browser, never solve). Bots: IPv4 addresses plus /64s spread over several /48s.

A real new visitor who gets the tiny 503 reloads after 5, 15, 30 and 60 seconds, then gives up.
One who gets a challenge needs 1 second to solve it. "Admitted" means the visitor received a
pass. Fixed in advance, same for both modes.

## Metrics, each mapped to 0..100

| Key | Metric | Mapping | Weight |
|---|---|---|---|
| N | Real new visitors who arrived during the flood and were admitted | the percentage | 40 |
| T | Median time for admitted newcomers to get in | 100 at 3 s or less, linear down to 0 at 60 s; 0 if nobody got in | 10 |
| R | Returning visitors' requests served | the percentage | 15 |
| A | API and crawler-like requests served | the percentage | 10 |
| O | Origin protection: bot requests that did NOT reach the origin | the percentage of bot requests sent | 20 |
| C | Cost: challenges issued per second during the flood | 100 at 50/s or less, linear down to 0 at 1000/s | 5 |

In `calm`, N, T, R, A are measured over the whole run, O counts as 100 and C is measured over
the whole run. In `long`, N and T are the average of two groups: newcomers arriving during the
flood, and newcomers arriving in the 5 minutes after it.

Scenario score = weighted mean of the six metrics. Overall score = weighted mean of the scenario
scores. N has the largest weight because the product promise is that real people keep getting
in; O is second because that is what the budget exists for.

Reported but not scored (informational): decisions per second of wall time, table sizes (trust
records, group tables), bot requests reaching the origin per second in absolute terms.

## Decision rule

Shed is the incumbent (simpler, already merged). **Tiered becomes the default only if all hold:**

1. Tiered's overall score is at least **3 points** above Shed's.
2. In no scenario does Tiered let more than **10% more** bot requests per second reach the
   origin than Shed does (and never more than 50 req/s more in absolute terms).
3. In `calm`, the two scenario scores differ by at most 1 point.
4. In `adaptive`, Tiered's N is not lower than Shed's N.

Otherwise Shed stays the default and Tiered stays an option. A difference under 3 points is a
tie, and a tie goes to Shed.

## Known limits of this benchmark (decided in advance, not excuses)

- It measures the decision logic only: no network, no TLS, no real browser.
- Retries depend on the answers, so after the first response the two modes see different
  traffic from real visitors. That is intended: it is what would happen.
- The crawler-like client is an ordinary non-browser client, because crawler verification is
  not wired into `decide()` yet.
- Wall-clock speed varies between runs; it is reported, never scored.
- The harness uses puzzle difficulty 4 for speed; solve time is modelled as a delay (1 s for a
  real browser, 20 ms for a bot).
- Bot counts, rates and the visitor patience model are in the harness constants and are part of
  this pre-registration: changing them after seeing results requires a dated note here.

## Amendment, 1 December 2026 (after the first Shed-only run, before any Tiered code or result existed)

What happened: on the six scenarios above, Shed admitted 100% of real newcomers everywhere. The
reason is a flaw in my scenario design, not a result about the modes: the "dumb" bots send 20
requests per second, above their own limit, so they are banned within about 20 seconds and stop
drawing on the new-client budget. The solving bots hold a trust record and never draw on it.
So the budget is empty only for the first seconds of each flood, and the two modes cannot
differ. The six scenarios never put the shield in the situation the question is about.

Added, with the weights fixed here before running them:

| Id | Scenario | Weight |
|---|---|---|
| polite | 3000 bots that never solve and send 8 req/s each (under their own limit, so never banned); half claim to be a browser | 20 |
| polite-adaptive | Same, all claim to be a browser | 20 |

Nothing else changes: same metrics, same weights per metric, same decision rule (rule 4 now also
applies to `polite-adaptive`). The harness prints both overall scores: the original six, and
all eight. I recommend deciding on all eight, because the original six do not exercise the
decision; the owner may prefer the original six, in which case the result is a tie and Shed
stays. This amendment was written knowing Shed's numbers on the original six and nothing about
Tiered.
