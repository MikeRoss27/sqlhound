# sqlhound benchmark — lab ground truth

Internal regression benchmark against `lab/lab.py`, fresh lab per
scenario. This proves the scanner still detects every surface it
was designed for, with no LIKELY false positives on paired safe
surfaces, and measures request cost. The external comparison
against sqlmap/Ghauri lives in `docs/external-benchmark.md`.

Cross-tenant scenarios are judged on the `[cross-tenant]` finding
only: the relation filter being interpreted is a separate true
positive even when tenant scope holds (score 30 there).

- Scenarios passed: **46/46**
- Recall (positive scenarios): **33/33**
- False positives (negative scenarios): **0/10**
- Total requests: **1571** (mean 34.2/scenario, delay 1 ms)

| Scenario | Expect | Best | Likely | Clean | Requests | Time | Verdict |
|---|---|---:|---:|---:|---:|---:|---|
| get-search | positive | 95 | 1 | 0 | 8 | 0.02s | PASS |
| get-safe | negative | 0 | 0 | 1 | 17 | 0.05s | PASS |
| like-search | positive | 95 | 1 | 0 | 20 | 0.06s | PASS |
| like-safe | negative | 0 | 0 | 1 | 17 | 0.06s | PASS |
| deep-or | positive | 95 | 1 | 0 | 44 | 0.12s | PASS |
| deep-dq | positive | 95 | 1 | 0 | 49 | 0.14s | PASS |
| deep-waf | positive | 95 | 1 | 0 | 60 | 0.15s | PASS |
| deep-safe | negative | 0 | 0 | 1 | 49 | 0.14s | PASS |
| timing-mysql | positive | 95 | 1 | 0 | 8 | 0.03s | PASS |
| timing-pg | positive | 70 | 1 | 0 | 29 | 6.1s | PASS |
| timing-mssql | positive | 70 | 1 | 0 | 35 | 6.09s | PASS |
| timing-sqlite | positive | 95 | 1 | 0 | 8 | 0.03s | PASS |
| get-invoices-sort | positive | 90 | 1 | 0 | 25 | 0.07s | PASS |
| json-search | positive | 95 | 1 | 0 | 8 | 0.02s | PASS |
| json-safe | negative | 0 | 0 | 1 | 17 | 0.05s | PASS |
| json-nested | positive | 95 | 1 | 0 | 8 | 0.03s | PASS |
| form-search | positive | 95 | 1 | 0 | 8 | 0.02s | PASS |
| dynamic-volatile | positive | 95 | 1 | 0 | 9 | 0.03s | PASS |
| graphql-variables | positive | 95 | 1 | 0 | 8 | 0.03s | PASS |
| graphql-inline | positive | 95 | 1 | 0 | 8 | 0.03s | PASS |
| graphql-safe | negative | 0 | 0 | 1 | 17 | 0.05s | PASS |
| orm-probes | positive | 80 | 1 | 0 | 57 | 0.15s | PASS |
| orm-safe | negative | 0 | 0 | 1 | 57 | 0.15s | PASS |
| orm-relation | positive | 70 | 1 | 1 | 40 | 0.11s | PASS |
| orm-relation-safe | negative | 0 | 0 | 2 | 40 | 0.1s | PASS |
| private-search-cookie | positive | 95 | 1 | 0 | 8 | 0.02s | PASS |
| cross-tenant | positive | 90 | 1 | 0 | 58 | 0.16s | PASS |
| cross-tenant-safe | negative | 30 | 0 | 1 | 58 | 0.16s | PASS |
| second-order | positive | 100 | 1 | 0 | 16 | 0.05s | PASS |
| second-order-safe | negative | 0 | 0 | 1 | 16 | 0.04s | PASS |
| header-xff | positive | 95 | 1 | 0 | 8 | 0.03s | PASS |
| cookie-pref | positive | 95 | 1 | 0 | 8 | 0.03s | PASS |
| multipart-search | positive | 95 | 1 | 0 | 8 | 0.03s | PASS |
| xml-search | positive | 95 | 1 | 0 | 8 | 0.02s | PASS |
| login-auth-search | positive | 95 | 1 | 0 | 10 | 0.03s | PASS |
| oob-callback | positive | 70 | 1 | 0 | 20 | 0.6s | PASS |
| paren-rebalanced | positive | 95 | 1 | 0 | 8 | 0.03s | PASS |
| sort-backtick | positive | 70 | 1 | 0 | 12 | 0.05s | PASS |
| limit-case | positive | 70 | 1 | 0 | 20 | 0.07s | PASS |
| error-canary-pg | positive | 95 | 1 | 0 | 63 | 0.16s | PASS |
| union-canary | positive | 95 | 1 | 0 | 70 | 0.18s | PASS |
| postgrest-or | positive | 70 | 1 | 0 | 37 | 0.1s | PASS |
| junk-control-safe | negative | 0 | 0 | 1 | 17 | 0.05s | PASS |
| crawl | aggregate | 95 | 5 | 3 | 122 | 0.33s | PASS |
| discover | aggregate | 95 | 12 | 5 | 272 | 0.91s | PASS |
| canary-multi-identity | aggregate | 100 | 2 | 1 | 86 | 0.22s | PASS |

Reproduce: `cargo build && python3 bench/benchmark.py --markdown docs/benchmark.md`
