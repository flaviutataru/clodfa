# Clodfa

**A self-hosted, open source edge layer you put in front of any web server to protect it, speed it up and cut its costs.**

Clodfa is built as **one small core** plus **optional modules**. You install only what you need.


## The core idea: early-exit pipelines

A request goes through a series of stages. Cheap stages go first; as soon as one stage decides, the request exits. The heavy machinery only runs when the light passes could not decide.

The `core` engine lets you:

- declare stages with what they **require**, what they **provide** and what they **cost**,
- check that an order is **valid** (local parent/child rules + global invariants),
- compute the **expected cost** of an order from measured exit rates,
- find the **cheapest valid order**.

Every Clodfa module (shield, cache, stats, ads) is a pipeline built on this core.

## Modules

| Module | Status | What it does |
|---|---|---|
| `core` | Phase 0 — working | Pipeline declaration, validation, cost model, optimizer |
| `shield` | Phase 1 — in progress | Anti-DDoS decision pipeline: 7-day trust store, IPv6 /64 grouping, rate limiter, browser proof-of-work challenge, evidence log + abuse-report drafts |
| `static` | planned | Reverse-proxy cache + static file serving |
| `stats` | planned | Visitor counts with no personal data, no cookies, k-anonymity |
| `ads` | planned | Fast, non-targeted ad serving decided at the edge |
| `autoscale` | planned | Spin up more shield instances under load (multi-node) |
| `editor` | planned | Visual drag-and-drop editor with cost heatmap |
| `dweb` | researched | Decentralized options: IPFS/DNSLink gateway, Tor onion with PoW, Yggdrasil mesh, Nostr relay (see `docs/DECENTRALIZED.md`) |
| `share` | designed | Mutual aid: strong servers lend capped capacity to weak ones (see `docs/MUTUAL_AID.md`) |

## Quick start

```bash
pip install pyyaml   # optional, for YAML pipelines (JSON works without it)
python -m core check examples/shield_pipeline.yaml
python -m core optimize examples/shield_pipeline.yaml
python -m unittest discover -s tests
```

## Shield safety principles

- The shield **passes, drops, refuses or slows down**. It never redirects traffic at an attacker's address: source addresses are often spoofed, and you would hit an innocent machine.
- Filter as low as possible (firewall / kernel) so the flood never reaches the application.
- Trust is **earned slowly** (7 days of good behaviour) and **revoked instantly** on the first abuse.
- Report, don't retaliate: collect evidence and report to the host's abuse contact, a CERT or AbuseIPDB, after a human review.

See `docs/PROJECT.md` for the full design document.

## License

Apache-2.0
