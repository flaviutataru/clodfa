# S4–S7, proxy part (branch s-proxy, commit c8ac5f1, based on 44f31b1)

189 Rust tests pass, 11 ignored (the same 14 `#[ignore]` attributes as the base). clippy `-D warnings`, fmt and the Python suite (56 OK) are green.

## Byte sizes (for the benchmark's bytes-out metric)

| Item | Bytes |
|---|---|
| Challenge page body | **597** (was 3,014) |
| Challenge response on the wire (status, headers, body, measured) | **976** (was ~3,430) |
| Sizing estimate `challenge_wire_bytes()` | 977 (includes hyper's `Connection: close`, 19 B) |
| `solver.<hash>.js` | **2,400**, cached for a year by browsers |
| Tiny 503 (unchanged) | 172 |

Headers dominate: the compact CSP is about 150 B.

## S4: cacheable solver, bandwidth reserve, bytes-out
- **Solver file:** `/__clodfa/solver.<16 hex of SHA-256>.js` is served with `public, max-age=31536000, immutable`, an ETag and `nosniff`. The script tag carries `integrity="sha256-…"` and `defer`.
  - `/__clodfa/solver.js` serves the same file with a one-day cache and ETag, answering 304 when unchanged.
  - The new CSP is `script-src 'self'; connect-src 'self'`.
  - The solver is served before the shield (the page that needs it was already decided), within a global budget of twice the reserve, at least 100/s; past that, the tiny 503.
- **`challenge_bandwidth_mbit`:** reserve challenges/s = `mbit × 1,000,000 ÷ 8 ÷ challenge_wire_bytes()`, burst = one second. 100 Mbit/s gives about 12,800 challenges/s. It feeds `ShieldConfig.reserved_challenge`, used by `tiered` and by the under-attack posture. 0 keeps the shield's 50/s.
- **Bytes-out per kind:** proxied, challenge, tiny503, verify, solver, error. Head bytes come from the response headers; body bytes from a counting body wrapper. Also counted: dropped connections and decisions. The numbers appear on an optional `stats_listen` page, refused unless the address is loopback.
  - A test checks that the counted challenge bytes match the bytes actually sent, within the `Connection: close` hyper adds.

## S5: minting outside the lock
Shield changes are additive:
- a `defer_mint` field and one `if` around the existing `issue` line;
- `decide_deferred` (a `Challenge` comes back with `challenge_token: None`);
- `minter()` returning a cloneable `challenge::Minter` (same secret, difficulty and lifetime; replay table untouched);
- `unix_now_s()`.

`decide` itself is unchanged. Tests: deferred and immediate decisions match, minted tokens verify only for their client, replay is still refused.

Measured (release, 2-core box, 600k unique addresses):

| | before (`decide`) | after (`decide_deferred` + mint outside) |
|---|---|---|
| lock hold per challenge decision | 3.2–3.4 µs | **0.45–0.8 µs** |
| throughput, 1 thread | ~180k/s | ~175–190k/s |
| 2 threads | ~177–193k/s | ~174–192k/s |
| 4 threads | ~181–195k/s | ~186–244k/s |

On two cores the work is CPU-bound either way, so throughput barely moves. The gain is a 7x shorter critical section, which matters for every other request and grows with core count. I couldn't reproduce last round's 4x collapse at 2 threads (12.9 µs/op): that run had a different shield config.

## S6
`log_only: true` in the YAML maps to `ShieldConfig.log_only`. Test: a 1-token budget with log_only lets five new browsers through, and the shield stats show `new_client_would_shed: 4`.

## S7: under attack
- `under_attack: off | on | auto`. `on` and `auto` require `challenge_bandwidth_mbit`; without it you get a plain error.
- Attack posture = Tiered with the bandwidth reserve; normal posture = the configured `flood_mode` and reserve. Both are applied through the additive `Shield::set_flood_mode` and `set_reserved_challenge`.
- **The `auto` signal:** every 10 s, (shed + would-be shed + reserve-issued) ÷ decided requests. It is the same in both postures, so switching does not hide its own trigger.
  - Engage at ≥ 0.2 for 120 s, with at least 100 requests per window.
  - Release at ≤ 0.05 for 600 s.
  - Anything in between resets both timers. All four values are configurable.
- Every switch is logged with its reason. The docs say that visitors without JavaScript are not served while it is on.
- Tests: `AutoSwitch` unit tests (engage, dip resets the timer, low traffic never engages, release); end to end with `on`, new browsers are challenged beyond the budget, bots get the 503, and switching off restores the shed.

## Hooks for the parallel branch
`HOOK(clear_pass)` and `HOOK(connection-id)` are marked in `Proxy::handle`. After S1 merges, those are about 5 lines each.

## Limitations
- One existing assertion (CSP text in `tests/proxy.rs`) changed with the policy.
- Bytes-out excludes TLS (none yet) and that one hyper header.
- The solver budget is global, so a solver-fetch flood can 503 real first-time visitors' script requests. That is bounded by the reserve-based rate.
- Not done: the reserve-sweep benchmark re-run (red team) and a Prometheus format.
