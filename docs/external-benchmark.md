# External benchmark — sqlhound vs sqlmap vs Ghauri

Run 2026-12-10 against local, intentionally vulnerable applications.
Detection only (no dumping/extraction), one known SQLi surface per app,
same URL/parameter/cookies for every tool, requests counted by a common
counting reverse proxy (`bench/external_benchmark.py`).

## Setup

- sqlhound 1.8.0: `scan --param <p> --delay-ms 1 --allow-timing --json`
- sqlmap 1.10.12.28#dev: `--batch --level=1 --risk=1 --technique=BEUST
  --flush-session --threads=1`
- Ghauri 1.4.3: `--batch --flush-session --level=1 --threads=1`
- Timeout: 300 s per run.

Targets:

- DVWA (commit `502ac15`, MariaDB 10.11), `security=low`,
  `GET /vulnerabilities/sqli/?id=1&Submit=Submit`, authenticated.
- DVWA `security=impossible` (prepared statements), same URL — negative
  control.
- WebGoat v2026.4 (HSQLDB), `POST /WebGoat/SqlInjection/assignment5b`,
  `login_count=0&userid=101`, authenticated.
- Juice Shop v20.5.0 (SQLite), `GET /rest/products/search?q=apple`.
  The query is `((name LIKE '%<q>%' OR description LIKE '%<q>%') AND
  deletedAt IS NULL)`; manually verified with
  `apple%')) AND 1=1-- ` (3 rows) vs `apple%')) AND 1=2-- ` (0 rows).

## Results

| Target | Tool | Detected | Requests | Time | Note |
|---|---|---:|---:|---:|---|
| DVWA low | sqlhound | yes (score 75) | 18 | 6.9s | timing probes included |
| DVWA low | sqlmap | yes | 75 | 15.6s | time-based, union |
| DVWA low | Ghauri | yes | 49 | 9.3s | boolean, time-based |
| DVWA impossible | sqlhound | no (score 0) | 19 | 0.2s | |
| DVWA impossible | sqlmap | no | 188 | 8.7s | |
| DVWA impossible | Ghauri | no | 1321 | 7.9s | |
| WebGoat 5b | sqlhound | yes (score 70) | 14 | 1.0s | |
| WebGoat 5b | sqlmap | yes | 5722 | 300s timeout | boolean injectable logged ~1s in, exhaustive technique/DBMS testing did not finish; requests/time are totals until timeout, not to first detection |
| WebGoat 5b | Ghauri | yes | 96 | 3.3s | boolean-based |
| Juice Shop search | sqlhound | yes (score 95) | 21 | 1.2s | confirmed via `boolean/like-paren` closing pair (v1.8; v1.7 scored 35 POSSIBLE) |
| Juice Shop search | sqlmap | no | 94 | 8.0s | level 1 |
| Juice Shop search | Ghauri | no | 732 | 20.2s | level 1 |

Totals: recall sqlhound 3/3 positive surfaces, sqlmap 2/3, Ghauri 2/3;
0 false positives on the single negative control for every tool.
Total requests: sqlhound 72, sqlmap 6079 (inflated by the WebGoat
timeout), Ghauri 2198. Total time: sqlhound 8.9s, sqlmap 332.3s,
Ghauri 40.7s.

## Reading

- On classic quoted/numeric contexts (DVWA, WebGoat), sqlhound confirms
  with far fewer requests than sqlmap/Ghauri at level 1.
- Juice Shop search separates the tools at these settings: sqlhound
  confirms it via closing-context boolean pairs (`<v>%')) AND 1=1-- `,
  added in v1.8 after v1.7 only surfaced it as POSSIBLE); sqlmap and
  Ghauri report it clean at level 1. Higher `--level`/`--risk` may
  change their result — not tested here.
- One surface per app and one negative control is a smoke benchmark,
  not a ranking. Per-stack apps and more negative surfaces are still
  needed before any superiority claim.

Reproduce: start the three apps locally (see `bench/external_benchmark.py`
target definitions), then `cargo build && python3 bench/external_benchmark.py`.
Raw logs and `results.json` land in `bench/external/results/` (gitignored).

## Re-run 2026-12-10 (v1.23.0, Juice Shop only)

DVWA/WebGoat could not be relaunched (no PHP/Java in the VM), so this
run covers the two Juice Shop surfaces, all three tools, level 1:

| Target | sqlhound | sqlmap | Ghauri |
|---|---|---|---|
| juice-shop-login | detected 95, 8 req, 0.7s | missed, 6 req | missed, 4 req |
| juice-shop-search | detected 95, 20 req, 1.0s | missed, 94 req | detected, 732 req, 13.0s |

Negative control spot-check: `GET /rest/products/1` path id scored
CLEAN 0 (17 requests). Still a smoke benchmark, not a ranking:
DVWA/WebGoat re-run and more hard negatives remain open.

Added surfaces beyond search/login (sqlhound only): track-order
dashed ID (hard NoSQL-ish case, score 15 weak, not claimed),
`/api/Products/1` and `/rest/products/1/reviews` negative controls
both CLEAN 0. Dashed tracking IDs are now recognized as path
parameters.
