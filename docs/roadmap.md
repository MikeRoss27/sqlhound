# Codebase + web review: what would make sqlhound stronger

Review 2026-12-10 of the codebase (7.7k lines Rust) against
sqlmap/Ghauri feature sets and current DAST/crawler practice.

## Done in v1.12 (this review)

- `--threads N` parallel scan tasks with a shared request counter
  (global cap preserved). Lab crawl at 50 ms delay: 4.9 s -> 2.0 s
  with 4 threads, identical findings and request count.
- WAF/rate-limit backoff: 429, or 403 with Retry-After/captcha/rate-limit
  signature, triggers exponential backoff or Retry-After (cap
  10 s). A blocked scan that keeps firing stays blocked.
- Junk-control error triple: quote-error signals are only credited
  when a benign-but-weird control value does not error the same
  way. Kills the generic-validation false positive class.
- DBMS fingerprint in error evidence; user-agent version fixed.

## Done in v1.13 (roadmap items 1-9, pragmatic versions)

Header/cookie surfaces, proxy, multipart/XML bodies, login with
CSRF harvest + 401 re-login, session resume, tamper layer, OOB
listener, SPA route mining + external render command, expanded
external benchmark targets (DVWA blind/medium, Juice Shop login;
Juice Shop search+login re-verified with sqlhound: 95/95).
Timing probes now skip already-confirmed parameters.

## Biggest remaining gaps, ranked

1. **No JavaScript execution.** SPAs render routes/forms/API calls
   client-side; a static crawler sees an empty shell. JS bundle
   mining compensates partly. A headless-browser mode (CDP) that
   records fetch/XHR traffic is the single largest coverage jump,
   and the largest dependency/weight cost.
2. **Header/cookie parameter injection.** sqlmap/Ghauri test
   Cookie and User-Agent/Referer surfaces at higher levels.
   sqlhound only tests query/path/form/JSON/GraphQL. Needs a
   Location::Header/Cookie and careful baseline handling.
3. **Session handling.** No login flow, no CSRF token refresh, no
   expired-session recovery. Long crawls on authenticated apps
   silently degrade to login pages.
4. **Proxy support.** No --proxy for Burp inspection or egress
   control; reqwest supports it, wiring is small.
5. **Multipart and XML/SOAP bodies.** Form/JSON/GraphQL only.
6. **Resume/session persistence.** Interrupted scans restart from
   zero; sqlmap/Ghauri resume.
7. **Tamper layer.** Only comment-space evasion exists (--deep).
   A measured tamper set (randomcase, between, charencode) needs
   a WAF in the loop to validate, otherwise it is payload noise.
8. **OOB confirmation.** No DNS/HTTP callback channel for fully
   blind surfaces; needs operator infrastructure by design.
9. **Real-world benchmark breadth.** One surface per external app
   is a smoke test. More targets (more DVWA levels, WebGoat
   lessons, a Node/Postgres app) before any ranking claim.

## Deliberately not chasing

Extraction, UNION dumps, OS/file access, stacked-query
exploitation: detection-only positioning is the differentiator,
with stateful surfaces (ORM leak, second-order canaries,
multi-identity) as the wedge.
