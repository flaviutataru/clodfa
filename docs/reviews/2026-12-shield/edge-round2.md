# Edge round 2 (researcher: crawlers + connection level)

Basis: my fetched sources (Google verify page, CERT VU#421644, Cloudflare MadeYouReset), plus background knowledge marked (bg) = not fetched this session. I read proxy `client.rs::is_browser`, and the three reports.

## 1. Proxy `is_browser` + challenge on HTML only: half right
- Right: challenge only GET/HEAD page loads (a challenge on POST loses the form; Cloudflare and Anubis-style gates (bg) do the same). Serving the gate as 503 + no-store is the SEO-safe choice.
- Wrong as a gate: `is_browser` = GET/HEAD + any User-Agent + `Accept: text/html`. Googlebot and Bingbot send exactly that, so **today every crawler gets a 503 with `noindex`** and cannot run the POST/reload. That is a deployment blocker, not a limitation: a multi-day 503 plus noindex deindexes. Crawler classification must run before `decide`, and verified crawlers must skip the challenge.
- Header heuristics are free to fake (red team #4 confirms: `Accept: */*` skips the puzzle and gets Scrub at the same rate). Real systems do not treat "looks like a browser" as a security signal; they use it only to choose the response type. Keep it for that, and make "non-browser, unverified" a **lower rate class with a shared budget**, not the same class (red-team fix 5; standard practice, e.g. HAProxy stick-table classes (bg)).
- Also add: `Sec-Fetch-Dest: document` as a stronger browser hint when present (bg), and never challenge `Accept: application/json`/API paths; give the operator a path allowlist.

## 2. State's 503-for-new-clients under flood
Right for real users and SEO, with two conditions.
- SEO: a short-lived 503 + Retry-After is exactly what Google documents as "temporarily busy" (bg: Search Central 5xx guidance). Danger is duration, not the code (PROJECT.md 21.2-3 already says it). So crawler verification must sit **before** the new-client budget, and verified crawlers must never draw on it.
- Users: shedding the unsolved is cheaper than challenging (challenge path measured 3838 ns vs ban 40 ns by red team, plus page and token bytes), and the solved/passed are verified first. Agree. But a global 500/s bucket is a collective punishment: during a real viral spike everyone new gets 503. Add `Retry-After` jitter and a log-only first release. I disagree with "budget guesses are fine": ship with measured numbers or a dry-run counter.

## 3. Merge PendingBudget and new-client budget?
**Not one bucket; one mechanism, two instances.** Same token-bucket type (state's, which is generic), different buckets. Reason: a fake-Googlebot flood must not drain the budget real new visitors need, and the reverse. Order in the proxy: connection guard -> crawler classify -> (verified: own per-operator limiter) -> (pending: PendingBudget, on empty fall through to normal path including new-client budget) -> decide. I would delete my own PendingBudget struct and reuse state's limiter to avoid two implementations.

## 4. CGNAT / shared IPs (red-team #2: 10 users on one address banned in 227 s)
Real systems: HAProxy/nginx keep per-IP counters only as a coarse tier and recommend raising thresholds for known NAT ranges (bg); Cloudflare-style systems key on IP + cookie/token fingerprint and treat a valid clearance token as its own identity (bg). Clodfa should:
1. Make the pass cookie an identity: after a valid pass, limit per pass (small LRU bucket inside the address entry, red-team fix 3), not per address. Never ban an address that has many distinct valid passes; ban pass-less requests first.
2. Strikes charged to the pass-less traffic only.
3. Same for my `ConnectionGuard`: 100 per address is wrong behind CGNAT; connection caps happen before any cookie exists, so use generous caps (500+), count only half-open/handshaking tightly, and rely on HTTP-level limits afterwards.
4. Operator list of known shared ranges (mobile carriers, universities) with multipliers; `/24` opt-in already exists in state.

## 5. Red-team fixes: standard vs risky
Standard: #2 open breaker = multiplier 1 (trivial); #7 wall-clock expiry; #8 tokens bind ban count; #9 sliding strike window with decay (leaky bucket); #4 hierarchy + new-client budget (done by state); separate ban table from LRU of trust (standard: bans/blocklists are their own structure); #6 seven days.
Novel/risky: baseline from median of same hour over past days (needs weeks of persisted data; seasonality bugs; start with a growth cap of +20%/day, which is simple); per-pass buckets (memory per pass must be capped); raising puzzle difficulty under load (bots solve; hurts weak phones, so cap at ~1 s of phone CPU and treat the puzzle as a speed bump, not a defence, since 11 ms/puzzle per core is the red team's measured fact).

## 6. Top 5 merge priorities and blockers
1. **BLOCKER: crawlers before challenge** (proxy challenges Googlebot today). Merge T4 crawler + proxy call order; fetch Bing/Apple ranges before release.
2. **BLOCKER: CGNAT/pass-as-identity** (#2): otherwise any office or mobile carrier gets banned.
3. State's T2/T3 merge, then fix #7 (open breaker), #8 (cold start; state already fixed), #10 (wall-clock expiry) because persistence makes them live.
4. Breaker baseline growth cap (#1): 1168x ramp defeats the breaker; cheapest fix is a per-day cap.
5. Connection layer in proxy: `ConnectionGuard` + `ReadBudget` (replace the single header timeout) and, before HTTP/2 exists, hold the H2 budgets until a library that exposes server-sent resets is chosen. No HTTP/2 or TLS yet, so slowloris and handshake limits are the real exposure.
Not blockers: ASN level, Python parity, metrics.
