# shield-debate (S1-S3 holes). Read-only step; numbers are the red team's from redteam_round4.rs / bench.md, not rerun.

**1. Solve cap locks out real users / can be weaponised: concede.** A flat 60/hour per address is wrong for CGNAT, and a pass-less machine can burn it for everybody. Smallest fix: only count solves that did not come from a connection already holding a valid pass, scale the cap with the address's observed distinct passes (floor 60, up to ~600 once it has days of history), and apply a separate per-/48 cap so one address cannot starve its own /24 neighbours. Cap hits then ask for a slower puzzle (difficulty +2), not refusal.

**2. Patient minting 7.5x after 5 days: concede.** My allowance grows with *active days*, but an attacker can touch each pass once a day. Fix: count a day only if the address showed at least N (say 3) distinct passes on distinct connections that day with human-like spacing, and cap growth by passes that were first seen on a *different day* than they were issued. Simplest: grow the factor only per pass that has existed 24h+ and been used on 2+ days.

**3. Pass-only mode locks newcomers out: concede.** Blocking all pass-less traffic includes the very request that obtains a pass. Fix: in pass-only mode still let pass-less browser requests through a small, address-wide challenge bucket (e.g. 1/s), and block only non-browser/pass-less non-challenge traffic. Renewal only when the flood continues, not on newcomer attempts.

**4. Breaker ceiling ratchets 2x per 30 days: concede.** Using the lowest of the last 5 weekly samples lets the anchor itself rise. Fix: anchor to the lowest sample *ever persisted within 90 days* plus a hard operator `max_trusted_rps`; refuse to record a weekly sample that is above the current ceiling (samples can only be recorded when baseline <= anchor x 1.2), so ramps do not move the floor. Document that legitimate long-term growth needs the operator to raise `max_trusted_rps`.

**5. Rebuttal (partial):** none of these four is a mistake of direction; each is a parameter I picked without measuring. I should have shipped S1 log-only first, as the verdict said for new budgets.

**Default position.** Keep **Shed** as the shipped default (pre-registered rule, Auto/Tiered did not win). But I support a new pre-registered run with a reserve of 15-25% of the link, because the sweep shows most of the newcomer gain at that size and a bounded byte cost. If it clears the rule, make **Auto with that smaller reserve** the default: quiet = Shed, sustained shedding engages Tiered. Decide on that data, not before.
