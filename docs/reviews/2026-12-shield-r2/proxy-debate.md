# Proxy view on the measured results (debate, round 3)

## Measurements
Scratch benchmark `scratchpad/chbench` (release build, r-wiring e14c428, **2-core box**, load generator on the same cores):

| What | Result |
|---|---|
| `decide` on first contact (challenge issued), 1 thread | 3.2–3.5 µs, about 290k/s |
| of which `Challenger::issue` alone | **2.5 µs** (HMAC, getrandom, formatting) |
| `decide`, new non-browser (no token) | 0.57 µs |
| challenge `decide`, 2 threads, one mutex | **12.9 µs/op, 77k/s**: contention makes it 4x slower than 1 thread |
| HTTP challenge, new TCP connection each | **23,300/s**, 3.4 KB each, 80 MB/s |
| HTTP challenge, keep-alive (64 connections) | 53,800/s, 185 MB/s |
| challenge page body | 3,014 B (script is 2.4 KB of it) |

**CPU: yes, the proxy can sustain about 16.4k challenges/s.** Minting at that rate is about 6% of one core. Plain HTTP reached 23k/s from new connections on two shared cores. I concede the CPU point to the red team.

Caveats:
- The mutex collapses under contention (4x per op at 2 threads). Minting outside the lock removes about 70% of the critical section; I now think it is worth doing, with a per-thread CSPRNG instead of one getrandom per token.
- TLS is the hidden cost, and it is not specific to this mode. Every fake browser costs a handshake whether it gets a challenge or a 503; challenging adds only 2.5 µs and about 3.3 KB.

**Bandwidth is the real limit, and I push back on that.** 16.4k × 3.4 KB = 56 MB/s, about **450 Mbit/s of egress** spent on bots:
Half of a 1 Gbit VPS link; a 100 Mbit plan tops out near 3,600 challenges/s; many hosts bill egress. The bench's score does not see the edge's own link. Moving the solver to a cacheable `/__clodfa/solver.js` (with SRI) brings a challenge to about 1 KB on the wire, roughly 130 Mbit/s at 16k/s. That should happen whichever mode wins.

## The third mode: agree in substance, not as a new mode
"Always challenge browsers, budget only non-browsers" is **Tiered with `reserved_challenge` sized to the box instead of 50/s**. Tiered lost because its reserve was 50/s against more than 12,000 fake browsers per second, not because of its design. My proposal:
- **Keep the two modes.** Make Tiered's reserve default to a bandwidth-derived figure: `egress share ÷ challenge bytes`, for example 20% of 1 Gbit ÷ 1 KB ≈ 25k/s, with a plain YAML knob `challenge_bandwidth_mbit`.
- **Re-run the benchmark with reserve = 16.4k/s.** It should reproduce the no-budget control's 95–96 while keeping the shed for non-browsers: the polite scenarios showed 260 bot req/s reaching the origin without any budget.

Cost to real users and SEO:
- **Real users: strictly better.** Real newcomers get the same challenge they get on a calm day instead of a 503: 100% vs 59.5% admitted in the polite scenarios.
- **SEO: neutral, if T4 works.** Verified crawlers skip the challenge (r-wiring), and pending claims take the non-browser path. An unverified crawler sees a 503 with `Retry-After` either way, and the challenge page also carries `noindex`.
- Risk: with stale range files or broken DNS, real Googlebot falls onto the non-browser budget; add crawler metrics first.

## The three R4 regressions
I agree all three are regressions, and **pass identity should not raise an address's ceiling on day one.**

1. **Minting multiplies the rate (8 passes → 8x).** The proxy has the signal the shield lacks. Real people behind a NAT arrive on separate TCP connections; a bot rotating passes reuses them. My proposals:
   - Pass the shield a connection id, and count distinct passes per connection. More than one is minting: revoke all but the first.
   - Grow `shared_addr_factor` only as distinct passes are seen on distinct connections over days, as the red team suggests.
2. **Pass traffic never banned.** Strike and revoke the *pass* (a bounded LRU of revoked pass ids, so memory scales with abusers, not users). The proxy then sends `Set-Cookie: clodfa_pass=; Max-Age=0` and a fresh challenge. This needs a `Decision` flag; it is about 10 lines in the proxy.
3. **Three passes buy ban immunity.** This is the shield's fix: protect only the pass holders, and keep strikes for pass-less traffic from that address. The proxy cannot help beyond the connection data in point 1.

/48 defaults: agree with the red team. Restore 400/1600 and expose `log_only` in the proxy YAML (R8) so operators run new limits in log-only mode first.

**Proxy work I'd take:** cacheable solver.js, minting outside the lock, connection id to `decide`, the cookie clear on revocation, `log_only` and `challenge_bandwidth_mbit` in YAML, crawler and guard metrics.
