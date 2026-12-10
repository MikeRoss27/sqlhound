# sqlhound benchmark — lab ground truth

Internal regression benchmark against `lab/lab.py`, fresh lab per
scenario. This proves the scanner still detects every surface it
was designed for, with no LIKELY false positives on paired safe
surfaces, and measures request cost. The external comparison
against sqlmap/Ghauri lives in `docs/external-benchmark.md`.

Cross-tenant scenarios are judged on the `[cross-tenant]` finding
only: the relation filter being interpreted is a separate true
positive even when tenant scope holds (score 30 there).

- Scenarios passed: **24/24**
- Recall (positive scenarios): **14/14**
- False positives (negative scenarios): **0/8**
- Total requests: **625** (mean 26.0/scenario, delay 1 ms)

| Scenario | Expect | Best | Likely | Clean | Requests | Time | Verdict |
|---|---|---:|---:|---:|---:|---:|---|
| get-search | positive | 95 | 1 | 0 | 7 | 0.03s | PASS |
| get-safe | negative | 0 | 0 | 1 | 13 | 0.05s | PASS |
| like-search | positive | 95 | 1 | 0 | 15 | 0.05s | PASS |
| like-safe | negative | 0 | 0 | 1 | 13 | 0.04s | PASS |
| get-invoices-sort | positive | 100 | 1 | 0 | 8 | 0.03s | PASS |
| json-search | positive | 95 | 1 | 0 | 7 | 0.02s | PASS |
| json-safe | negative | 0 | 0 | 1 | 13 | 0.04s | PASS |
| json-nested | positive | 95 | 1 | 0 | 7 | 0.02s | PASS |
| form-search | positive | 95 | 1 | 0 | 7 | 0.02s | PASS |
| dynamic-volatile | positive | 95 | 1 | 0 | 8 | 0.04s | PASS |
| graphql-variables | positive | 95 | 1 | 0 | 7 | 0.03s | PASS |
| graphql-inline | positive | 95 | 1 | 0 | 7 | 0.03s | PASS |
| graphql-safe | negative | 0 | 0 | 1 | 13 | 0.04s | PASS |
| orm-probes | positive | 80 | 1 | 0 | 37 | 0.11s | PASS |
| orm-safe | negative | 0 | 0 | 1 | 37 | 0.1s | PASS |
| orm-relation | positive | 70 | 1 | 1 | 36 | 0.1s | PASS |
| orm-relation-safe | negative | 0 | 0 | 2 | 36 | 0.09s | PASS |
| private-search-cookie | positive | 95 | 1 | 0 | 7 | 0.03s | PASS |
| cross-tenant | positive | 90 | 1 | 0 | 54 | 0.17s | PASS |
| cross-tenant-safe | negative | 30 | 0 | 1 | 54 | 0.16s | PASS |
| second-order | positive | 100 | 1 | 0 | 16 | 0.05s | PASS |
| second-order-safe | negative | 0 | 0 | 1 | 16 | 0.05s | PASS |
| discover | aggregate | 100 | 9 | 4 | 136 | 0.4s | PASS |
| canary-multi-identity | aggregate | 100 | 2 | 1 | 71 | 0.24s | PASS |

Reproduce: `cargo build && python3 bench/benchmark.py --markdown docs/benchmark.md`
