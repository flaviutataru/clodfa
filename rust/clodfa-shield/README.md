# clodfa-shield (Rust)

Skeleton of the production shield: the decision logic, ported from the Python reference (`../../shield/`), with no networking yet.

| Module | What it does |
|---|---|
| `key` | Client grouping key: IPv4 address or IPv6 /64 prefix (IPv4-mapped handled) |
| `ratelimit` | Token bucket per client in a bounded LRU; trusted clients get a higher limit, never none |
| `trust` | Trust as a score (docs/PROJECT.md §22): rises slowly (capped per day), falls fast, erodes with real absence, graduated levels, capped doubling bans |
| `breaker` | Trust circuit breaker: learns the calm-period rate of trusted traffic and sends everyone back to normal checks on a spike |
| `challenge` | Stateless HMAC proof-of-work challenges and pass tokens (same formats as Python), canonical-only, bounded replay table |
| `shield` | The decision pipeline, cheapest first: invalid → banned → rate limit → fast lane → browser challenge/pass → scrub; tiny 503 block page |

```bash
cd rust
cargo test        # 25 tests
cargo clippy --all-targets
```

The HTTP front that calls `Shield::decide` is `../clodfa-proxy`. Next: a persistent shared secret and state, hierarchical IPv6 limits, then the eBPF/XDP fast path. See `docs/HANDOFF.md`.
