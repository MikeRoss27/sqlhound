# Benchmark: sqlhound vs injekt — 2026-12-12

Head-to-head detection benchmark against
[injekt](https://github.com/HaK0exe/injekt) upstream main
`48456ece784b58fbd3542414c1f8512210fd6e53` (v0.4.0), debug builds on
both sides. Detection: sqlhound score ≥ 70, injekt confidence ≥ 0.7.
Requests counted by a reverse proxy in front of each target, same
URL / parameter / cookie / body for both tools. injekt ran with
`--allow-private --threads 1 --rate-limit 50 --jitter 0,0 --seed 42`,
default techniques (jitter disabled in its favour; its real default
would make its times longer). sqlhound ran with `--delay-ms 1
--allow-timing --json`. Timeout 300 s per target and tool unless noted.

## Totals

| Section | sqlhound | injekt |
|---|---|---|
| External (6 vulnerable, 4 negative) | **recall 5/6, FP 0/4, 248 requests, 12.1 s total** | recall 4/6, FP 0/4, 1,467 proxy requests, 952 s |
| Built healthy negatives (3) | **FP 0/3, 123 requests, 5.5 s** | FP **2/3**, 333 requests, 85 s |
| Modern lab (34 positive, 10 negative, 3 aggregate) | **47/47, recall 34/34, FP 0/10** | recall 3/34 within a 120 s/scenario budget, FP 0/10, 23 timeouts, 6,207 proxy requests |

## External surfaces (DVWA, WebGoat, Juice Shop)

| Surface | Vuln | sqlhound | req | s | injekt | req proxy (self) | s |
|---|---|---|---:|---:|---|---:|---:|
| dvwa-sqli-low | yes | YES (85) | 12 | 0.6 | YES (0.99) | 222 (102) | 175.2 |
| dvwa-sqli-blind-low | yes | YES (70) | 12 | 1.2 | no (0) | 101 (101) | 27.7 |
| dvwa-sqli-medium | yes | YES (70) | 8 | 0.6 | YES (0.94) | 300 (105) | 255.8 |
| dvwa-sqli-impossible | no | no (0) | 41 | 0.4 | no (0) | 204 (102) | 28.2 |
| webgoat-assignment5b | yes | YES (70) | 8 | 0.5 | YES (0.8) | 111 (109) | 25.4 |
| juice-shop-login | yes | no (0) | 3 | 0.3 | YES (1.0) | 192 (96) | 138.6 |
| juice-shop-search | yes | YES (95) | 20 | 1.1 | TIMEOUT 300 s | 328 | 300.1 |
| juice-shop-track-order | no | no (15) | 62 | 3.1 | no (0) | 3 (3) | 0.4 |
| juice-shop-product-id | no | no (0) | 41 | 2.4 | no (0) | 3 (3) | 0.4 |
| juice-shop-reviews-id | no | no (0) | 41 | 1.9 | no (0) | 3 (3) | 0.4 |

Notes, honestly:

- sqlhound's only external miss, Juice Shop login, was baseline
  flakiness: the endpoint mints a fresh JWT per request, and when the
  baseline samples straddle a one-second boundary the rotating token
  read as an unstable baseline. Immediate rerun detected it (85, 8
  requests). Fixed in sqlhound v1.28.1 by masking whole JWTs before
  cluster tokenization; verified 10/10 runs forced across second
  boundaries (raw similarity 0.12–0.17, cluster similarity 1.00).
- injekt missed DVWA blind and timed out on Juice Shop search,
  stuck in ORDER BY enumeration. Its three Juice negatives at
  3 requests are not really tested: its `-p <path-param>` filter
  matched zero parameters and probed nothing. Without `-p`
  (supplementary run) it false-positived at 0.8 on product-id and
  track-order through its GraphQL error channel, 173 proxy requests
  each.
- injekt's internal request counter under-declares the traffic the
  proxy sees on DVWA / Juice login (102 announced vs 222 seen,
  105 vs 300, 96 vs 192). Both numbers are shown; the proxy is the
  network measure. The exact cause of the surplus was not isolated.

## Built healthy negatives

| Surface | sqlhound | req | s | injekt | req proxy | s |
|---|---|---:|---:|---|---:|---:|
| healthy-graphql-no-node | no (0) | 41 | 1.9 | YES (0.8) | 128 | 43.3 |
| healthy-orm-prisma-leak | no (0) | 41 | 1.8 | YES (0.8) | 103 | 21.1 |
| healthy-orm-clean | no (0) | 41 | 1.8 | no (0) | 102 | 20.9 |

Both injekt false positives come from error channels that fire at a
fixed 0.8 confidence on a keyword (`graphql` in a validation error,
`prisma` in a validation error) with no baseline or junk control.
A fix gating both channels on a control response, plus repairing
injekt's GraphQL envelope (invalid JSON, mismatched variable), was
contributed upstream as
[HaK0exe/injekt#29](https://github.com/HaK0exe/injekt/pull/29).
This benchmark used the unpatched upstream build.

## Modern lab

sqlhound 47/47 confirmed ([docs/benchmark.md](benchmark.md)).
injekt in generic mode concluded only 3/34 positives within a
120 s/scenario budget, with 23 timeouts: its default scan
(12 techniques, UNION enumeration, time probes, second pass,
DBMS fingerprinting) almost always exceeds two minutes once a
surface answers like a vulnerable one. Spot-check at a 300 s budget
on three simple positives: 3/3 detected in 219–259 s and
269–297 proxy requests each. So injekt's lab recall is
budget-bound, not proof of detection incapacity; the measured
difference is cost per surface, where sqlhound concludes in
8–20 requests and under a second. No injekt false positives on the
10 lab negatives. Second-order store/trigger, cross-tenant
multi-identity, ORM relations, GraphQL introspection and ORM
operators have no generic injekt equivalent and were run as generic
scans of the nearest endpoint.

## Limits

- Debug builds both sides; injekt jitter disabled; threads 1.
- One surface per app, default level (no injekt `--level 2/3`, no
  sqlhound `--deep` except lab scenarios that require it), one run
  per surface except the noted rerun and spot-checks: no variance
  statistics.
- The lab is built with sqlhound: its 47/47 is a regression floor,
  not proof of general superiority. The external and healthy-negative
  sections are the most probative.
- injekt is the more complete tool on classic exploitation,
  extraction, OPSEC and packaging; this benchmark measures
  detection only, which is sqlhound's stated scope.
