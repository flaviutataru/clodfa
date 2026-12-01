# Edge debate, round 3 (operator view)

No new sources fetched; production-practice statements are background knowledge (bg), not cited.

## Budget sizing
Large CDNs absorb floods with spare anycast capacity (bg), so they never size challenges against one link. A self-hosted box can't, and the usual small-host practice (HAProxy/nginx rate rules, bg) is to cap any "cheap response" class at a minority share of uplink so real responses still fit. So the bench's sweep is right and "knob = full link" was the wrong pre-registration: test **15, 20, 25% of link**. One correction to H1: it counts HTTP bytes only. Over HTTPS each new connection also sends a certificate chain (several KB, bg) plus handshake and ACK overhead, which dwarfs the 976 B page. Measure egress at the interface (or add a TLS-overhead constant), otherwise "fits the link" is flattering. For x10, agree: only `block_mode: drop` or upstream filtering helps; document it.

## Under-attack modes
Cloudflare's Under Attack is a manual toggle, Anubis is always-on for sites already hit (bg). Auto engaging 130 s after the flood starts is slow; production escalation keys on observed saturation (5xx, origin latency, egress) and reacts in seconds, then leaves slowly with hysteresis. Test entry at 10, 30, 130 s, with the guard driven by *measured* egress, not the formula.

## Which holes matter most
1. **Hole 1 + 2 (solve cap): top blocker.** 60 solves/hour/address locks out real users behind a French mobile-carrier or office address, and one device spends ~1 s CPU to deny 50 newcomers. Real systems don't hard-refuse per address; per-address state should only slow, never refuse.
2. **Hole 4 (pass-only mode) is the same class**: attacker-renewable lockout of newcomers on a shared address. Fix both together: pass-less traffic always gets a small per-address challenge budget.
3. Hole 3 (patient minting, 7.5x): real but needs days, bounded; fix by aggregate-behaviour cap.
4. Hole 5 (ceiling ratchet): low risk for operators if `max_trusted_rps` is asked at setup; make it a prompted setting.

## CGNAT
Cookie-as-identity is right (bg: clearance tokens are per client). The lesson from holes 1/2/4: any per-address counter that can *deny* is a weapon against shared addresses; counters may throttle, bans only hit pass-less abusers.

## Next pre-registered run
- Reserve at 15/20/25% of link; H1 on measured interface bytes incl. TLS overhead.
- Auto with entry delay 10/30/130 s.
- New scenarios: CGNAT of 300 users plus a griefing device (holes 1, 2, 4); a no-JS share (report separately, 0% today); 1 Gbit link.
- Gate: newcomers behind a shared address with an attacker >= 80% of calm.
- Keep rule text frozen before running; log any harness change.
