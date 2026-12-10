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

## Done in v1.14-v1.16

- v1.14: rebalanced no-comment closings, `-- -` everywhere, OR
  promotion on credited quote error, identifier-direction pairs
  (bare/backtick/bracket/double-quote), gated LIMIT CASE pair.
- v1.15: per-DBMS error-canary and UNION canary, gated `--deep`
  and score < 70, detection proof only, no dump.
- v1.16: ORM 2026 families (`in`/`not`, root `OR:[...]`
  combinator, Sequelize `leaf::text` cast key, PostgREST `.or()`
  grammar) and replayable proof: baseline/true/false curl in the
  JSON and Markdown reports, sensitive header values redacted,
  header/cookie surfaces carrying the tested value explicitly.

## Biggest remaining gaps, ranked

1. **Persistent application model.** Resume saves findings, not
   the state graph (pages, forms, identities, planted canaries)
   across days. A human hunt resumes from a model; sqlhound
   still restarts discovery.
2. **N identities everywhere.** Cross-tenant and trigger-admin
   exist in pockets. The general form tests each surface under
   each role and diffs "seen by A, not by B" automatically.
3. **Remaining 2026 families.** Identifier/alias/key position,
   GraphQL `where`/`orderBy` input objects, second-order on a
   stored ID, text-to-SQL surfaces.
4. **Real-world benchmark breadth.** One surface per external app
   is a smoke test. 50+ real surfaces, including hard negatives
   (WAF, generic validation, volatile content), before any
   ranking claim.
5. **Explicit request budget and pacing.** Adaptive oracle stops
   early; a per-target budget with WAF-aware pacing and
   stop-on-sufficient-proof everywhere is still missing.
6. **No JavaScript execution.** SPA route mining plus an external
   `--render-cmd` compensates partly. A headless-browser mode
   (CDP) recording fetch/XHR is the largest coverage jump and
   the largest dependency/weight cost.

## Deliberately not chasing

Extraction, UNION dumps, OS/file access, stacked-query
exploitation: detection-only positioning is the differentiator,
with stateful surfaces (ORM leak, second-order canaries,
multi-identity) as the wedge.
