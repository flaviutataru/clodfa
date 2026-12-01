# clodfa-shield (Rust)

Skeleton of the production shield: the decision logic, ported from the Python reference (`../../shield/`), with no networking yet.

| Module | What it does |
|---|---|
| `key` | Client grouping key: IPv4 address or IPv6 /64 prefix (IPv4-mapped handled) |
| `ratelimit` | Token bucket per client in a bounded LRU; trusted clients get a higher limit, never none |
| `trust` | Trust as a score (docs/PROJECT.md §22): rises slowly (capped per day), falls fast, erodes with real absence, graduated levels, capped doubling bans |
| `breaker` | Trust circuit breaker: learns the calm-period rate of trusted traffic and sends everyone back to normal checks on a spike |
| `challenge` | Stateless HMAC proof-of-work challenges and pass tokens (same formats as Python), canonical-only, bounded replay table |
| `secret` | Shared HMAC secret file: generated 0600 on first run, refuses a group/world-readable file |
| `persist` | Versioned, checksummed state file (trust records, bans, breaker baseline); atomic write; a bad file means a fresh start, never a crash |
| `shield` | The decision pipeline, cheapest first: invalid → banned → rate limit → fast lane → browser challenge/pass → scrub; tiny 503 block page |

```bash
cd rust
cargo test
cargo clippy --all-targets
```

The HTTP front that calls `Shield::decide` is `../clodfa-proxy`. See `docs/HANDOFF.md` for what is next.

## Flood modes and log-only

`ShieldConfig::flood_mode` decides what brand-new clients get once the global new-client budget is empty:

| Mode | New browser | New non-browser |
|---|---|---|
| `Shed` (default) | tiny 503 | tiny 503 |
| `Tiered` | a challenge from `reserved_challenge` (default 50/s, burst 100), then 503 | tiny 503 |

Clients that present a valid pass or a solved challenge are verified before any budget. The default stays `Shed` until measured results decide. In the proxy: `flood_mode: shed|tiered`.
`ShieldConfig::log_only = true` counts group-limit, new-client and reserved-budget refusals in `ShieldStats` (`*_would_*`) without enforcing them.

## Rules worth knowing

- Token expiry is wall-clock (`Clock::unix_ms`); a pass carries the client's ban count, so a new ban kills older passes.
- A valid pass is an identity (its 64-bit id is inside the token) with its own bucket. A pass that exceeds its own bucket is struck and, after three strikes, **revoked** (bounded list, persisted); `Decision::clear_pass` tells the proxy to delete the dead cookie. The address is not struck for a pass's abuse.
- Pass traffic of one address shares an allowance that starts at 2x one client and grows by 2 for each further day with pass traffic, up to 8x, and never beyond the number of distinct recent passes: minting passes today buys nothing. A second different pass on one connection (`Request::conn_id`) is minting and does not count. Puzzle solutions are capped per address per hour (60).
- An address with 3 or more distinct valid passes in 10 minutes is not banned for a pass-less flood: it goes into **pass-only mode** for an hour (pass-less traffic gets the 503, pass holders keep working).
- Requests with a valid pass count against their own group buckets (4x the strict /56 and /48 budgets), so a big /48 of real users is served while pass-less floods keep the strict budget.
- The trust breaker's baseline cannot exceed 2x the lowest weekly baseline of the last 30 days (persisted), nor an optional operator `max_trusted_rps`.
- Unverified non-browsers get half the browser rate. High trust needs score 70, 7 days since the first check and 4 active days, and is counted against its own (4x) group buckets. With the trust breaker open, everyone has multiplier 1.
