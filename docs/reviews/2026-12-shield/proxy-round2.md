# Debate round 2: the proxy implementer's view (branch shield-proxy, 7bfed28)

## Red-team findings: what my proxy makes worse or better
- **#4, the puzzle is optional: worse in practice.** Anyone can now skip the puzzle with real HTTP: drop `Accept: text/html`, or send a POST (I challenge only GET/HEAD so form bodies survive; I keep that). A stricter browser test changes nothing, because lying *downwards* is the attack. The fix is in the shield: a lower rate class for unverified non-browsers (red-team fix 5).
- **#2, shared addresses: neutral, with a new way to make it worse.** If a CDN's ranges are missing from `trusted_proxies`, the whole CDN becomes one address and #2 happens at scale. I will log a warning when one untrusted peer sends many distinct XFF values.
- **#10, token expiry uses uptime: a blocker for wiring T2.** With the persistent secret, a restarted proxy (uptime back at 0) accepts old passes long past expiry. **I disagree with state.md** that a Unix clock "breaks all callers": the Challenger can take wall-clock seconds separately. This must land before the proxy loads the secret.
- **#13, challenge is the costliest path (3.8 µs), and it runs inside my global mutex.** Under a first-contact flood, the HMAC work is serialized. Fix: mint the token outside the lock (issuing is stateless).
- **Mutex vs save_state:** I will export under the lock and write outside it. The export is still a stall of tens of ms, so it should be chunked later.

## state.md integration
- No API conflicts. `Request` is unchanged, I build `ShieldConfig` with `..Default`, and nothing depends on `RateLimiter`. I will switch to `try_new` so hierarchy errors become plain config errors. Text conflicts only: HANDOFF.md, shield README, Cargo.lock.
- Wiring: a `state_dir` setting, `secret.rs::load_or_create` at start (its errors already read as sentences), `load_state` with the `RestoreReport` logged, a 60 s save task, and a final save after the drain. **I must add SIGTERM**: I only handle Ctrl-C, and systemd/Docker send SIGTERM.
- **New-client budget → tiny 503: I disagree for browsers.** A viral spike brings real newcomers during a flood; a 503 gives them no way to prove themselves, while a challenge costs no memory. Proposal:
  1. When the budget runs out, non-browsers get 503.
  2. Browsers get a challenge with higher difficulty from a second, larger challenge budget.
  3. Only after that is spent do browsers get 503 too.

  I will also move the solver to a cacheable `/__clodfa/solver.js`: the page drops from about 3 KB to about 600 B.

## edge.md integration
- **Crawler pre-step:** `classify(ip, UA)` in `handle()` before `decide`. The ip is the derived client IP, which is valid because XFF is already trust-checked. Two problems:
  - (a) `verify<R: Resolver>` is synchronous. On tokio it would block a worker thread, and std has no reverse DNS. I want a split API ("next lookup" / "feed result") driven by an async resolver task (hickory, one new dependency).
  - (b) "Verified: exempt from ban, own bucket" cannot be expressed through `decide` today. Mapping it to `is_browser=false` would strike and ban a real Googlebot. Add `Request.crawler: Handling` so ban logic stays inside the shield.
- **ConnectionGuard:** `admit()` in my accept loop, `release()` in the per-connection task's drop guard. It replaces my semaphore. Key on the socket peer (agreed), but **exempt or separately cap `trusted_proxies`**, or a CDN front hits the 100 cap at once.
- **CGNAT vs per-IP caps:** 100 (about 16 browsers) is fine. **Dropping to 20 under pressure is not:** it shuts out a carrier NAT when it matters. Under pressure, close idle keep-alives first; lower caps only for addresses with no recent valid pass.
- **ReadBudget:** hyper only has a fixed header timeout; a minimum data rate needs an `AsyncRead` wrapper (plus a body wrapper). Doable in the proxy alone.
- **H2Budget:** hyper/h2 expose no per-frame hooks. For HTTP/2, use hyper's built-in reset/stream limits and pin h2 ≥ 0.4.11; keep H2Budget as the spec. Agree on log-only mode first.

## Top 5 merge priorities
1. Token expiry on wall-clock time (#10). It blocks safe use of the persistent secret.
2. T2 wired into the proxy: secret file, load/periodic export/save, SIGTERM.
3. Crawler pre-step plus `Request.crawler`, before any public deployment.
4. ConnectionGuard replacing my semaphore (trusted proxies exempt), then ReadBudget.
5. Small shield fixes that change proxy-visible behaviour: open breaker → multiplier 1 (#7), lower class for unverified non-browsers (#4), challenge issuance outside the lock.

## Proposed merge order
1. **shield-redteam**: tests only, `#[ignore]`d, no conflicts. These become the regression gauge.
2. **shield-state**: changes the shield, and its API is compatible with mine. Re-run the red-team suite and expect #3/#8 to flip.
3. **shield-proxy**: rebased on state. Text conflicts only. Then a small follow-up PR wiring secret/state/SIGTERM (after the #10 fix).
4. **shield-edge**: adds modules only (a one-line lib.rs conflict). Its wiring into the proxy is a separate PR, after the classify API split.
