# Proof of concept: the page-learning engine

*Plan, 29 November 2026. Goal: find out, fast and honestly, whether learning a site's pages from the outside (no code changes, no database access) produces something a plain cache can't.*

## What exactly we're testing

The review (PROJECT.md §21.2, item 7) showed that caching a page's "skeleton" saves nothing on its own, because the app renders the whole page anyway. So the proof of concept tests the parts that **can** win without touching the app:

1. **Smarter cache keys.** Learn which query parameters actually change a page (`q`, `page`) and which don't (`utm_*`, `ref`, session junk), so more requests hit the same cache entry. This is what the `No-Vary-Search` header lets a server declare by hand; we want Clodfa to learn it automatically.
2. **Safety.** Detect, from the outside, what must never be shared: CSRF tokens, nonces, per-user blocks, timestamps. A page with such zones is either not cached or cached with those zones excluded.
3. **Lifetimes.** Learn how often each kind of page really changes, and pick a TTL from that instead of a guess.
4. **Search input.** Separate a page's real content from its template (menu, footer, sidebars), so the built-in search indexes only the content.

If the engine can't beat a simple cache on (1) and (3) while staying at **zero unsafe serves** on (2), we stop building it. That's the point of doing this first.

## The fastest route (about four evenings)

### Day 1: a test site where we know the right answers
A small Flask app with the traps real sites have, each zone labelled with a hidden `data-truth` attribute (template / content / volatile / private) so we can score the engine:
- home, `/article/<id>`, `/search?q=…&page=…`, `/product/<id>` with a price that changes now and then;
- tracking parameters (`utm_source`, `fbclid`) that don't change anything;
- a CSRF token and a CSP nonce that change on **every** request;
- `/fr/…` and `/en/…` versions of the same pages (same boxes, different text);
- a logged-in page whose greeting and cart depend on a cookie;
- a "last updated" timestamp in the footer.

Plus a traffic generator that replays realistic visits (popular pages often, long tail rarely, random tracking parameters, some logged-in users).

### Day 2: the learner (Python, reusing existing libraries)
1. **Group URLs into masks**: same path shape and parameter names; numbers and slugs become `{id}` (`/article/{id}`, `/search?q&page`).
2. **Compare responses** per mask with an HTML parser (`lxml` or `selectolax`): give every DOM node a path, hash its text and attributes, and watch how each one behaves:
   - same everywhere → **template**;
   - changes when a parameter changes → **content**, linked to that parameter;
   - changes even for an identical request → **volatile** (tokens, nonces, clocks);
   - changes with the session cookie → **private**.
   Everything is grouped **per language**, so a translated menu isn't mistaken for content.
3. **Parameter relevance**: for each parameter, does changing it alone change any content zone? If never, it leaves the cache key. Output written as a `No-Vary-Search`-style rule per mask.
4. **TTL**: from how often content zones changed during observation.
5. **Content extraction**: compare our template/content split with `trafilatura`, an established open source tool for pulling the main content out of web pages, as a sanity baseline.

The academic field is called template detection or wrapper induction; the core trick (compare several pages built from the same template and keep what differs) is well established, so we reuse the idea rather than invent it.

### Day 3: the scorecard
Replay the same traffic against three caches and compare:

| Cache | Key | What it shows |
|---|---|---|
| A. Naive | full URL | the floor |
| B. Standard | URL minus known tracking params, bypass on session cookie | what a careful Nginx/Varnish setup does today |
| C. Clodfa learned | learned key per mask, learned TTL, learned safety flags | the experiment |

Measured:
- **cache hit rate** and backend requests saved (C vs B);
- **unsafe serves**: a token, nonce or private block served to the wrong visitor: **must be 0**;
- **stale serves**: content older than its real change;
- **zone classification accuracy** against the `data-truth` labels;
- **search precision**: share of indexed text that came from content zones.

### Day 4: a real CMS, no labels
Run the learner against a stock WordPress (Docker, sample content, a cache plugin off). No ground truth here: we check the hit rate against baseline B and spot-check a few pages by hand for anything unsafe.

## Success and stop criteria

| Result | Decision |
|---|---|
| C beats B by **≥ 15%** in hit rate, **0 unsafe serves**, ≥ 95% zone accuracy, volatile zones 100% detected | Build it into Clodfa (Rust later), freeze the module interfaces |
| C ≈ B, safe | Keep only the cheap wins (parameter learning, TTLs, search extraction); drop the rest |
| Any unsafe serve that can't be fixed by design | Stop; ship only owner-declared rules |

## What we reuse

- Parsers: `lxml` / `selectolax`; content-extraction baseline: `trafilatura`.
- Traffic replay: a small script, or Locust for bigger runs.
- Output format: `No-Vary-Search` semantics (ignored parameters / `except` list), so the result is a standard rule, not a private format.
- The existing Clodfa `core` cost model to report savings.

Everything stays in a `poc/` folder, separate from the shield, and runs with `python poc/run.py`.

## Sources
- No-Vary-Search header: https://http.dev/no-vary-search
- Template detection across pages of one site: https://arxiv.org/abs/1409.2590
- Survey of web data extraction techniques: https://arxiv.org/abs/1207.0246
- trafilatura: https://github.com/adbar/trafilatura
