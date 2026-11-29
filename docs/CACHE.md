# Clodfa layered cache — design

*Design note, 29 November 2026. Module: `static` (layered cache, snapshots, static files).*

Goal: answer as many requests as possible **without touching the application**, never serve one user's private data to another, and never serve stale content longer than the site owner allows.

## Overview

A request that passed the shield walks down the layers, fastest first. The first layer that has a fresh answer responds (early exit, like everything in Clodfa).

```
              request (signed by the shield)
                          │
   ┌──────────────────────▼──────────────────────┐
   │ L0  Static files   (disk + kernel sendfile) │  images, CSS, JS, downloads
   ├─────────────────────────────────────────────┤
   │ L1  In-process memory  (per core, µs)       │  hottest pages and fragments
   ├─────────────────────────────────────────────┤
   │ L2  Shared cache  (Redis-compatible, ~ms)   │  everything cacheable, shared by all servers
   ├─────────────────────────────────────────────┤
   │ L3  Snapshots  (pre-rendered HTML on disk)  │  dynamic pages frozen as static, used under load
   ├─────────────────────────────────────────────┤
   │     Origin  (the application: PHP, Python…) │  only when every layer missed
   └─────────────────────────────────────────────┘
```

Each layer is defined by the same five rules: **what it stores, how big it is, how long an item lives, how it is refreshed, and how it is invalidated.**

---

## L0 — Static files

**Stores:** files that are the same for everyone: images, CSS, JS, fonts, downloads, release archives.

**Size:** the disk; the hottest files are also kept in L1.

**Lifetime:** files with a content hash in their name (`app.3f9a1c.js`) are immutable: served with `Cache-Control: public, max-age=31536000, immutable`. Other files get a configurable lifetime (default 1 hour) plus an `ETag` so browsers revalidate cheaply (`304 Not Modified`).

**Refresh:** none needed: the file on disk is the truth. Clodfa watches the folder (inotify) and notices changes instantly.

**Invalidation:** automatic when the file changes on disk; or by deploying a new hashed file name.

**Speed tricks:** `sendfile` (zero copy from disk to network), pre-compressed variants built once (`.br` and `.gz` next to the original) and picked by the browser's `Accept-Encoding`, range requests for big downloads.

---

## L1 — In-process memory

**Stores:** the hottest responses (full pages and fragments) and hot static files, as ready-to-send bytes, already compressed.

**Size:** small and bounded, set in megabytes (default 256 MB). In the Rust server it is **split per CPU core** (shared-nothing: no locks), each core owning its slice.

**Admission and eviction:** not plain LRU. A new item must prove it's popular before it can push out an established one (frequency-based admission, the W-TinyLFU approach used by modern caches). This stops a crawler or an attacker scanning random URLs from flushing the cache.

**Lifetime:** the item's TTL, capped by L1's own maximum (default 60 s). L1 is short-lived on purpose: it's the layer most likely to drift, so it trusts L2 for longer storage.

**Refresh:** **stale-while-revalidate**: when an item expires, the next visitor still gets the old copy instantly while one background request fetches the new one. Visitors never wait for a refresh.

**Invalidation:** by key, by tag, or by prefix, delivered through the invalidation bus (see below). Because L1 lives inside each server, every server must hear every purge.

**On failure:** none possible; if memory pressure rises, L1 shrinks first.

---

## L2 — Shared cache (Redis-compatible)

**Stores:** every cacheable response, fragment and (optionally) database query result. Shared by all Clodfa servers of a site, so one server's work benefits all.

**Size:** large (gigabytes). Uses an existing Redis/Valkey if the site has one; otherwise Clodfa can run an embedded store. Eviction: the store's LFU policy.

**Lifetime:** from the origin's `Cache-Control` (`s-maxage`, `max-age`), or the owner's per-path rules, or the self-tuning engine's suggestion. Stored alongside: a **grace period** (how long a stale copy may still be served if the origin is slow or down, default 1 hour) and the item's **tags**.

**Refresh:** stale-while-revalidate as in L1, plus **request coalescing**: if a thousand visitors ask for the same expired page at once, only one request goes to the origin and the 999 others wait for that answer (a short lock in L2 makes this work across servers).

**Invalidation:**
1. **Tags (surrogate keys):** the origin labels a response, e.g. `X-Clodfa-Tags: product-42 category-7`. When product 42 changes, one purge of tag `product-42` removes every page that showed it: the product page, the category listing, the search results.
2. **Purge API:** `POST /_clodfa/purge` (signed, admin only) by URL, prefix or tag; CMS plugins (WordPress etc.) call it on save.
3. **Database change events:** if the DB proxy or a change stream is enabled (see PROJECT.md §12.9, §15.2), a row change automatically purges the tags that depend on it.
4. **TTL** as the safety net when nothing else fires.

**On failure:** if L2 is unreachable, Clodfa keeps working from L1 and L3 and goes to the origin; it never errors because of the cache.

---

## L3 — Snapshots (pre-rendered dynamic pages)

**Stores:** static HTML copies of dynamic pages (home, category pages, articles, search results for frequent keywords), generated ahead of time.

**Size:** disk; only the pages the owner selected or the self-tuning engine found most valuable (by traffic × generation cost).

**When it's used** (owner chooses per page):
- **Under load only** (default): above 95% load, or when the origin is slow or down, Clodfa serves snapshots instead of running the app. Back to dynamic only below 80% (hysteresis, so it doesn't flip back and forth).
- **Always:** for pages that rarely change.
- **Never:** login, cart, checkout, forms, account pages, and any response tied to a logged-in user.

**Lifetime:** regenerated on a schedule (default every 10 minutes for popular pages), and immediately when a tag they depend on is purged.

**Refresh:** regeneration runs in the background at low priority, never during a load spike (that's exactly when the origin must be spared).

**Invalidation:** same tags as L2; a purge marks the snapshot stale and schedules regeneration; a stale snapshot is still better than an error page under load.

---

## Rules that apply to every layer

**What is never cached (safety first):**
- responses to requests carrying a session/auth cookie or `Authorization` header (unless the owner explicitly marks a path as shared);
- responses with `Set-Cookie`, `Cache-Control: private` or `no-store`;
- non-`GET`/`HEAD` methods; error responses except short negative caching of `404` (default 30 s).

**The cache key:** host + path + **normalized** query string (parameters sorted, tracking parameters like `utm_*`, `fbclid` removed) + language + the request headers listed in the response's `Vary`. Headers **not** in the key are never allowed to change the response (protection against cache poisoning: an attacker can't plant a malicious variant through an unkeyed header).

**Web cache deception:** a URL like `/account/profile.css` must not be cached as a static file just because of its extension. A response is cached only if the response itself allows it (`Cache-Control`, no `Set-Cookie`) and the request carried no session; the extension alone never decides.

**What "load" means** (for snapshots): a combination of origin response time (p95), origin error rate and CPU usage, measured over a short window; the owner can pick which signals count.

**Per-user parts of shared pages:** a page that is 95% shared (article) and 5% personal ("Hello, Maria", cart count) is cached as the shared part, with the personal part filled in separately (edge-side includes or a small JS call). Optional, owner-configured.

**Invalidation bus:** purges are published once (Redis pub/sub or Clodfa's own channel) and every server applies them to its L1, L2 view and L3. A purge is acknowledged only when all live servers confirm.

**Cache warming:** after a deploy or restart, Clodfa pre-loads the pages the learning engine knows are hottest, so the first visitors don't all hit the origin.

**Observability:** hit ratio per layer and per path, bytes saved, origin requests avoided, coalesced requests, stale serves; all shown in the admin panel.

---

## Pluggable layers

Every layer is a **module behind one small interface**, so owners can swap or add layers without touching the rest:

```
get(key) -> entry | miss        set(key, entry, ttl, tags)
purge(key | prefix | tag)       stats()
```

- **L2 backends:** Redis/Valkey (default), Memcached, embedded store, or anything that implements the interface.
- **Custom layers:** written in any language through the plugin system (WebAssembly or external hook, see PROJECT.md §18.3), e.g. an S3/R2 layer for very large files, or a site-specific fragment cache.
- **Order:** layers are pipeline stages like everything else (they declare `requires` / `provides` / `cost` / hit rate), so the core can measure them and place a custom layer where it is cheapest.

## Example configuration

```yaml
cache:
  l1:
    size: 256MB
    max_ttl: 60s
  l2:
    backend: redis://127.0.0.1:6379   # or memcached://…, embedded, or a plugin
    grace: 1h
  snapshots:
    mode: under_load          # under_load | always | never (per-path override below)
    load_on: 95%
    load_off: 80%
    refresh: 10m
  never_cache:
    - /login
    - /cart*
    - /checkout*
    - /account*
  rules:
    - path: /blog/*
      ttl: 10m
      snapshot: always
    - path: /search
      ttl: 2m
      key_params: [q, page]   # ignore every other parameter
```

## Build order

1. L0 + L1 with stale-while-revalidate and coalescing (single server).
2. Cache key normalization, never-cache rules, tags and the purge API.
3. L2 (Redis) with cross-server coalescing and the invalidation bus.
4. L3 snapshots with load hysteresis.
5. DB-change-driven invalidation and cache warming from the learning engine.
