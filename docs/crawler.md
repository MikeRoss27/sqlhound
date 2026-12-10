# Crawler algorithm (v1.11)

Goal: from one seed URL, spend a bounded page/request budget where
SQL injection actually lives, without drowning in catalog and
pagination duplicates or clicking state-changing links.

## 1. Seeds

- The seed URL itself.
- `robots.txt` sitemap declarations (max 2) plus `/sitemap.xml`;
  a sitemap index is expanded one level (max 5 children) and up to
  50 `<loc>` entries total become depth-1 seeds. HTML/XML entities
  in hrefs, form actions and `<loc>` values are decoded (`&amp;`
  must not become a bogus `amp;sort` parameter), and `<base href>`
  re-roots relative resolution. `Disallow` rules
  are deliberately not honored: this is an authorized scanner and
  disallowed paths are often the interesting ones.

## 2. URL templates (anti-explosion)

Every URL is reduced to a template before deduplication:

- Identifier path segments collapse: numeric -> `{id}`, UUID ->
  `{uuid}`, long hex -> `{hex}`.
- Query values drop out; parameter names are sorted and deduped.

`/products/1`, `/products/2`, `/products/999?page=3` become
`/products/{id}` and `/products/{id}?page`: two crawl targets, not
three thousand. Visited set and task signatures both key on the
template.

## 3. Priority queue (best-first, not BFS)

The frontier is a priority queue, ties broken by insertion order.
Score for a URL at depth d:

- +50 has query parameters
- +30 a hot parameter name (q, search, sort, order, filter, id,
  category, name, ...)
- +20 a hot path word (search, api, catalog, product, user,
  order, report, export, admin, ...)
- +15 an identifier path segment
- -30 pagination-only (`?page=`, `?offset=`, `?cursor=` alone)
- -5 per depth level

With `--crawl-max-pages` as the budget, hot surfaces are visited
before the long tail.

## 4. Extraction per page

- `<a href>` links, same-origin only, static assets skipped.
- HTML forms GET/POST: text/search/number/hidden/email/url/tel/
  textarea/**select** fields are testable; CSRF fields are
  preserved but never tested; password/file/checkbox ignored.
- Query parameters of the page URL itself.
- **Path parameters**: identifier segments (`/products/42`) become
  testable parameters (`product_id@path2 [path]`), mutated in the
  path with percent-encoding. This also works in direct `scan`
  mode on a REST URL.

## 5. Guardrails

- Same origin only (scheme+host+port).
- Dangerous GET endpoints are never enqueued: any segment
  containing logout, signout, delete, remove, destroy.
- Depth cap (`--crawl-depth`, default 2), page cap
  (`--crawl-max-pages`), global request cap, inter-request delay.
- Tasks deduplicated by method + template + parameter name, so
  the same surface found via link, form and sitemap is scanned
  once, with provenance (`via link`, `via form`, ...).

## 6. Hand-off

Each discovered task (method, URL, body, parameter) goes through
the same adaptive oracle as a direct scan. `discover` additionally
mines JS bundles, OpenAPI and GraphQL on top of the crawled pages;
the canary graph reuses the crawler under base and trigger
identities.

## Lab proof

Home page linking /products/1..3, ?page=2..3, a logout link, a
sort `<select>`, plus a sitemap-only /hidden-search: crawl yields
8 tasks, 5 LIKELY (hidden-search via sitemap, sort via select,
search form GET, product_id path, search POST), 3 clean, 89
requests. Internal benchmark 33/33.
