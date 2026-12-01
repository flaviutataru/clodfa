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

---

# Round S amendment, 1 December 2026 (written before seeing any S1-S7 code or result)

Round 3 result under the rule above: Shed 91.72, Tiered (reserve 50/s) 91.65, tie, Shed stayed.
What I know while writing this: those numbers, and that an unbudgeted control scored higher.
What I do not know: anything about the S1-S7 implementations. The rule above stays as the
record of round 3; this section governs the next decision.

## S.1 Candidates for the default

| Candidate | Definition |
|---|---|
| **Shed** | incumbent, shipped defaults |
| **Tiered-sized** | Tiered with the reserve sized from the link: the shipped `challenge_bandwidth_mbit` knob set to the link size, nothing else tuned |
| **Auto** | the shipped under-attack switch in `auto`, nothing else tuned |

Each candidate is run for a 100 Mbit link (the reference: a small self-hosted site) and
reported also for 1 Gbit. The default is decided on the 100 Mbit numbers.

Reserve sweep (informational, shows the curve; not candidates): Tiered with reserve 50, 2,000,
20,000 per second and unbounded, on the three `polite*` scenarios only (the others never empty
the budget, as round 3 showed).

## S.2 New measurements

**Bytes out.** Every shield-generated response is charged its full HTTP size (status line,
headers, body, uncompressed): tiny 503 = the length of `tiny_503()`; challenge = page bytes;
solver script = script bytes, charged once per client that runs JavaScript when the script is
cacheable (real JS visitors and solving bots; dumb bots never fetch it), and zero when it is
inlined in the page. Two size sets are reported:
- *before*: page 3,400 B, script inlined (today's page).
- *after*: placeholder page 1,000 B + script 2,400 B cacheable. **Replacement procedure:** after
  the merge, both numbers are replaced by the byte length of the real responses of the merged
  proxy (headers included), read from a proxy test or measured by rendering them; the commit
  that replaces them changes those two constants and nothing else.
Responses forwarded from the origin are not counted (not the shield's bytes).
Reported per scenario: mean and peak-second shield bytes during the flood, as a share of the
link. A drop (`block_mode: drop`) would be zero bytes; all candidates use the default tiny 503.

**No-JS visitors.** A separate stream of real newcomers who cannot run JavaScript (one every 10
seconds, about 2% of newcomers). They reload on the same patience schedule; a challenge is a
failure for them. They count as served when one of their requests reaches the origin.
For all newcomers, "admitted" now means "a request reached the origin" (so a mode that does not
challenge in calm times is measured fairly); for the old modes this is the same event as before.

**Bigger flood.** New scenario `polite-adaptive-x10`: 30,000 bots, 8 req/s each, all claiming
to be a browser, 2 minutes. Weight 20. The other eight scenarios and weights are unchanged.

## S.3 Scoring (replaces the metric weights for this decision)

| Key | Metric | Mapping | Weight |
|---|---|---|---|
| N | JS newcomers admitted (arrived during the flood) | percentage | 40 |
| T | median time to get in | as before | 5 |
| J | no-JS newcomers served, whole run | percentage | 5 |
| R | returning visitors' requests served | percentage | 15 |
| A | API and crawler-like requests served | percentage | 10 |
| O | bot requests kept from the origin | percentage | 20 |
| B | mean shield bytes out during the flood, *after* sizes, 100 Mbit link | 100 at 5% of the link or less, linear to 0 at 50% | 5 |

(C, challenges per second, is replaced by B: bytes are the real cost.)

## S.4 How the default is chosen

Hard constraints, each checked in every scenario on the 100 Mbit link with *after* sizes. A
candidate that breaks one is out:
- **H1 bandwidth:** mean shield bytes during the flood at most 50% of the link, peak second at
  most 80%.
- **H2 origin:** bot requests per second reaching the origin at most 10% and 50 req/s above
  Shed's.
- **H3 calm:** calm score within 1 point of the best candidate's calm score.

Among the candidates left: a challenger must beat Shed by **at least 3 points** overall, else
Shed stays. If both challengers do, the higher one wins; if they are within 1 point of each
other, Tiered-sized wins (no attack detector to fool). If the winner on 100 Mbit breaks H1 or
H2 on 1 Gbit, that is reported as a blocker, not silently accepted.

## S.5 Regression gates (not scored; they gate any release, whatever the default)

All in `rust/clodfa-shield/tests/redteam_round3.rs`, to be un-ignored by the fix, thresholds
fixed here:
1. **Pass minting:** one address holding 8 or 50 fresh passes gets at most 2x the requests of
   one ordinary client over 10 minutes.
2. **Pass flood:** after one hour at 1000 req/s with one valid pass, that same pass no longer
   reaches the origin (revoked or source banned), tested after a 30 s pause.
3. **Three passes:** an address that showed 3 passes and then floods without a pass is banned.
4. **Breaker ramp:** a 1.3x-per-window ramp leaves the baseline at most 5x calm after 30 days
   and after 60 days.
Also re-run, reported, not gates: real users of one /48 (target: under 5% blocked for 300
users), paced solving-flood eviction.

## S.6 Limits known in advance

- Bandwidth is modelled from response sizes; TCP/TLS overhead and inbound traffic are ignored.
- The placeholder sizes are guesses until replaced; B and H1 computed on them are provisional.
- `Auto` may depend on signals this harness does not produce (connection counts, CPU). If it
  cannot be driven from `decide()` alone, I will say so rather than approximate it.
- Wall-clock speed remains informational.

## S.7 Corrections after the first validation run (1 December 2026, still before any S1-S7 code)

I ran the extended harness once on the pre-S code (Shed, Tiered at 50, and Tiered with my own
stand-in formula for the sized reserve). That run showed three defects in the harness and the
rule. They are fixed here, before the implementations are merged or seen; the numbers of that
first run are discarded.

1. **Same-millisecond ordering bias (harness bug).** Real visitors were always processed first
   within their millisecond, so they won every token of any budget refilling at 1000/s or
   more. Requests in the same millisecond are now served in a seeded random order. This
   slightly changes every scenario's numbers compared with round 3.
2. **`polite-adaptive-x10` was too short.** 120 s of flood against 110 s of visitor patience:
   nearly everyone got in after the flood ended. It now lasts 300 s.
3. **H1 was impossible.** In the x10 scenario the tiny 503 alone is about 3.4 times a 100 Mbit
   link, so Shed itself "broke" H1 and nothing could pass. H1 now reads: a challenger is out
   if, in any scenario, its mean shield bytes exceed **both** 50% of the link **and** Shed's
   mean in that scenario plus 10 points of link share (same for the peak second with 80%).
   Shed is the floor and is exempt; where Shed alone exceeds the link, the report says so
   ("this flood needs `block_mode: drop` or filtering upstream"), because no answer fits.

Nothing else changes: candidates, weights, H2, H3, the 3-point margin and the gates stay.
