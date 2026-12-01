# Edge debate (standards/research voice)

Honesty: I fetched nothing new this round. Statements about Cloudflare Under Attack mode, Anubis, HAProxy and anomaly baselines are background knowledge (bg), not cited. Numbers are from modes.md, bench.md, results.md.

## 1. Third mode "always challenge browsers, budget only non-browsers"
What real systems do (bg): Cloudflare's Under Attack mode and Anubis both issue a JS/PoW interstitial to every new visitor and then rely on a clearance cookie. Both are an *operator-switched escalation* (Under Attack is a toggle; Anubis is deployed by sites already being scraped) with allowlists for known crawlers and API paths. Neither is the quiet default.
- **Red team is right on the science.** Control 96.24 vs 91.72 shows that when bots claim to be browsers, the challenge itself protects the origin and nobody real is shed. Shedding newcomers (59.5% admitted in polite) is a genuine cost, and I concede my round-2 "shed is right for users" was too comfortable.
- **Red team (and the benchmark) is wrong to call it default-ready.** Weight 5 for challenges prices the defender's cost at nearly zero. The control sends ~16,400 challenges/s; at ~2 to 3 KB each that is roughly 40 MB/s (about 300+ Mbit/s) of egress from one small VPS, the exact resource a self-hosted operator lacks. Add a bytes-out metric and a cap on challenge bandwidth before judging.
- **Position:** keep Shed as the zero-config default; ship the third mode as `under_attack: challenge_browsers`, entered automatically when shed ratio stays high for N seconds and egress is below a configured ceiling, and left by hysteresis. Document that it is the Cloudflare-style switch. Benchmark it with the bandwidth metric before anyone calls it better.

## 2. Per-cookie identity vs per-IP
Per-IP only is known-broken behind shared addresses (red team #2 is right). But clearance cookies are only as good as their issuance cost. Cloudflare binds clearance to client attributes and expires it quickly (bg). So:
- Red team is right that **pass minting multiplies the rate** (8 passes = 8x): an identity that costs ~6 ms of CPU is not an identity. Fix as proposed: the shared-address factor must be *earned over days from observed distinct users*, never on the first minute, and issuance per address per hour must be capped.
- Right that **pass traffic must be strikeable**: put a pass id in the signed token, strike and revoke the pass, keep a small bounded revoked-id table. Pass-less traffic from that address keeps its strikes (closes "three passes buy ban immunity"). The benchmark author's fix text matches; I agree and see no reason to wait for a reproduction.
- Disagree with "address-wide pass bucket at 8x": ratio of an address to one client should follow the number of distinct passes seen over days, capped (say 8) and decaying.

## 3. Group limits
Lowering /48 to 150/s was fitting to a test (bench audit is right: 300 real users in a /48 lose 55%). HAProxy-style tables key v6 on /64 and add coarser tiers only with generous limits (bg). Restore 400/1600, keep `log_only` on for the first release, and make the red-team test relative to configured budget. Agree with the audit.

## 4. Baseline cap: relative vs absolute
Relative caps compound (+20%/day = 285x in 30 days; I predicted this class of flaw). Anomaly detectors anchor to a long, robust reference such as the median or a low percentile of the same hour over weeks (bg). Concrete: baseline <= 2x the 30-day low percentile, **plus an operator-set absolute `max_trusted_rps`** (self-hosted operators know their capacity; it is explainable and impossible to ramp). Disagree with the audit only on one point: a relaxed test bound is fine if a second test measures the 30-day end state.

## 5. Default for a self-hosted product
- Operator friction: zero config = Shed + first-week log-only counters + one-line `under_attack`.
- No-JS users (Tor, text browsers, strict extensions): challenge only first-contact HTML GET, include a `<noscript>` message with a retry-later explanation, never challenge `Accept: application/json` or operator-listed paths, offer an operator allowlist. Accept that no-JS visitors are unserved during an attack; say so in the docs.
- SEO: verified crawlers bypass (done in wiring); pending claimants take the normal path without challenge (done); keep 503 short-lived and reset to normal automatically.

## Merge blockers I would set
1. Pass strikes/revocation and earned shared-address factor (three regressions).
2. /48 default restored.
3. Baseline anchored to 30-day reference plus absolute ceiling.
4. Bandwidth metric added to the flood bench before choosing between Shed and the third mode.
