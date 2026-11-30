# T2 + T3 report (branch shield-state, worktree /home/claude/wt-state)

## Built
**T2 secret** (`secret.rs`): `load_or_create(path)`. First run generates 32 random bytes (hex, 64 chars) into a private temp file (0600) and hard-links it into place, so two workers starting together agree and nobody reads a half-written file. Existing file: checked on the open handle; mode & 0o077 != 0 -> `InsecurePermissions` error with "chmod 600" hint; wrong format -> `Malformed`, never overwritten (silent regeneration would hide a deploy mistake and invalidate all tokens). Symlinks followed (Docker/K8s secrets).
**T2 state** (`persist.rs`, `Shield::save_state/load_state/export_state/import_state`): hand-written line text format v1 with FNV-1a checksum and record count; atomic write (temp, fsync, rename, dir fsync), mode 0600. Persists trust records (score, ban remaining, ban count, today's gain) and breaker baseline. Expired bans / zero scores skipped. `load_state` never fails: missing = `NoFile`; bad checksum, truncation, unknown version, hostile numbers, huge or non-UTF8 file = `Fresh{warning}`, file moved to `<name>.corrupt`.
**T3** (`HierarchyConfig` in `ShieldConfig.hierarchy`): per-level `RateLimiter<u64>` (limiter now generic, default key unchanged) keyed by `ClientKey::group(prefix)`. Defaults: v6 /56 100/s burst 400, /48 400/s burst 1600 (vs /64 10/s, 40); v4 levels empty (/24 opt-in). Validated (`try_new`; `new` panics with the message). Order: ban, own limit, groups (finest first), fast lane, then challenge. New-client budget: global token bucket (500/s, burst 1000), `None` disables. Exposed `ShieldStats`, `group_table_sizes()`.
Unrelated fix: breaker taught a baseline of 0 from the empty time before the first request (clock starts at 0), so sites with >200 trusted req/min tripped at once and never recovered. Fixed + test.

## Design choices / rejected
- Text format over serde+bincode/JSON: no new deps in the internet-facing crate, readable by admins, strict parser. Rejected embedded DB (overkill for one file).
- Persisted times are relative (idle, ban remaining) plus wall save time, because the monotonic clock restarts at 0. Downtime counts as idle (erosion) and ban time served. Rejected changing the Clock to unix-based (breaks all callers).
- Group refusal = 503 with no strike/ban: banning a /48 or striking a /64 for neighbours' traffic would let an attacker get innocents banned.
- Finest level first, refused requests don't spend coarser budgets: one abusive /64 can't drain its /48; the flood's cost is bounded by the small group tables, not the /64 table.
- High trust skips group limits (keeps own 4x limit and the breaker); Medium and below are subject. Rejected multiplying shared buckets per caller (the cap would flap).
- New-client budget answers tiny 503, not a challenge: under flood the challenge page and token cost more than the shed. Budget is spent only when about to issue a challenge or pass an unverified client to origin; valid pass/solved challenge are verified first, so people who did the work are never starved. "New" = no trust record.

## Limitations
- Trust records and replay tables are per process. Workers share only the secret; a snapshot file should be owned by one worker or per-worker paths (last writer wins). No periodic-save scheduler: the proxy must call `save_state` (e.g. every minute and on shutdown).
- Strikes, buckets, group counters, used-nonce table not persisted (restart refills buckets; replay of an unexpired challenge possible after restart).
- Secret: owner uid not checked; Unix-only permission check.
- /24 off by default; ASN level not done. Group limits use a single rate per level, not per-trust multipliers beyond own level.
- Default budgets are guesses; no measurement yet. A viral legit spike over 500 new clients/s gets 503s.
- Snapshot save is O(records) under the caller's lock (500k records about tens of ms): export under lock, write outside.

## Next
Wire into clodfa-proxy (secret from file, periodic save, SIGTERM save); ASN/operator level; replay table persistence or short TTL cap; metrics export of `ShieldStats`; Python reference parity for hierarchy (rule 9) if desired.

Tests: 68 Rust passing (36 unit, 12 hierarchy, 6 pipeline, 14 state), clippy -D warnings and fmt clean.
