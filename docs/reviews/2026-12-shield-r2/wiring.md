# Round 3: wiring (VERDICT items 3 and 7)

Branch `r-wiring`, commit c88d97a (based on 5289c6b). 147 Rust tests pass (13 known-weakness tests still ignored); clippy `-D warnings`, fmt and the Python suite are green.

## Shield changes (kept small for the merge)
- `Request.crawler: CrawlerStatus` (None/Pending/Verified, default None, re-exported).
- A branch in `decide` right after the ban check:
  - **Verified:** its own crawler bucket (4x the client rate and burst, `CRAWLER_RATE_MULTIPLIER`), then Scrub. No challenge, no group limits, no strike, no ban, no trust.
  - **Pending:** the normal per-client and group limits plus the new-client budget, then Scrub. No strike, ban or challenge.
- `crawler.rs`, split so an async resolver can drive the DNS check: `rdns_candidates` (names worth a forward lookup) → `conclude` (pure) → `record` (cache). `verify()` is built on these steps; its tests are unchanged.
- New `tests/crawlers.rs` (6 tests) covers both branches and the async-style steps.

## Proxy
- **Crawlers:** `classify` runs before `decide` (cache lookups only). A background task (hickory resolver, 2 s per query, 8 at a time, no duplicate checks) runs reverse DNS and forward confirm. The verifier lock is never held during DNS.
  - Pending claims share one budget (20/s, burst 100); past it, or without DNS, they take the normal path.
  - Published range files load from `crawler_ranges` (operator + file, several files per operator merged). A refused file stops start-up with a plain message.
  - `X-Clodfa-Reason` is sent upstream.
- **State:**
  - `state_dir` (created 0700) holds `secret` (`secret::load_or_create`) and `shield.state`.
  - `load_state` runs at start and its outcome is logged. State is saved every `save_interval_s` (60) and once more after the shutdown drain: `export_state` under the lock, `write_atomic` on a blocking thread.
  - Ctrl-C and SIGTERM both trigger a graceful shutdown.
  - Without `state_dir`, start-up prints a note.
- **ConnectionGuard:** admitted at accept, keyed on the socket peer and released by a drop guard. Trusted proxies are exempt, the cap is 100 per address, and `pressure_per_client` equals the normal cap, so it never tightens under load (CGNAT). New connections: 20/s per address (burst 60), configurable. The global semaphore stays as the cap for everyone.
- **ReadBudget:**
  - A socket wrapper applies the minimum data rate from the first byte of a request's headers until the handler runs. It goes passive while the request is served and re-arms when the response body is dropped. hyper's `header_read_timeout` = `header_max_s` stays as the hard ceiling, including for idle keep-alive.
  - A body wrapper applies the same rule to proxied uploads and to the verify endpoint.
  - Byte caps stay with hyper and the verify limit.
- `tests/wiring.rs` (7 tests, raw TCP, fake DNS): Googlebot by range or by reverse DNS proxied, fake Googlebot challenged, a pass survives a restart (secret 0600), per-address cap with trusted proxies exempt, header drip cut in about 1 s (hyper's ceiling is 30 s), stalled upload cut.

## Not done, and why
- **Challenge tokens are still minted inside the lock.** Moving them out needs `decide` to return "issue a challenge" and the caller to own a shareable `Challenger`. That is an API change to the same function the parallel agent is editing for flood modes and wall-clock expiry. Issuing costs about 3.8 µs; measure under load first.
- **R1 (wall-clock expiry) is still a blocker** before deploying with `state_dir`. There is a TODO in `Proxy::new`. My restart test passes only because uptime restarts at 0, which is the bug R1 fixes.

## Merge notes
- Conflict risk with the flood-mode/rate-class branch is limited to `shield.rs`: one new enum, one field, one `decide` branch after the ban check, a struct field and its constructor line.
- If the new rate classes put unverified non-browsers in a lower class, the Pending branch should probably use that class too (it calls `self.limiter.allow(key, now, 1.0)`).
- Docs: proxy README, `example.yaml`, HANDOFF (T4/R7 ticked, R1 blocker), CLAUDE.md.

## Known limitations
- Range files are not refreshed automatically: cron plus restart for now.
- Upload bytes sent after the response count toward the next request's header budget (harmless, imprecise).
- No metrics yet (stderr on failures only).
- A ban issued before verification still applies to a later-verified crawler: the ban check comes first, as specified.
- New budgets are not log-only yet (VERDICT item 8).
