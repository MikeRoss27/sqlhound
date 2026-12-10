# Payload families reviewed (2026) and what sqlhound kept

Web review 2026-12-10 of current SQLi cheat sheets and references
(PayloadsAllTheThings, PortSwigger-style blind techniques, sqlmap
technique taxonomy, modern ORM/GraphQL/second-order write-ups).
sqlhound is detection-only, so extraction payloads (UNION dumps,
error-based exfiltration, OOB, stacked queries, file/OS) were
deliberately not adopted.

## Kept, already present before this review

- Quote/error differential, boolean string/numeric pairs
- Closing-context pairs: LIKE, LIKE+paren, paren, comment (v1.8)
- Identifier/order oracle for sort parameters
- ORM operator/lookup and relational canaries, cross-tenant
- GraphQL variables + inline arguments, JSON/form/query surfaces
- Second-order canary graph, multi-identity triggers
- Bounded timing (MySQL SLEEP), response clustering

## Added in v1.9.0 behind `--deep`

Opt-in because each family costs requests on every parameter:

- `boolean/or` / `boolean/numeric-or` — OR pairs for baselines that
  match nothing, where AND pairs cannot diverge. The oracle now
  accepts the inverted orientation (false~baseline, true diverges).
- `boolean/double-quote`, `boolean/double-quote-paren` —
  double-quoted string contexts.
- `boolean/conditional-error` — `CASE WHEN … THEN 1 ELSE 1/0 END`
  for endpoints whose content does not change with the result set
  (DBMS-dependent: division by zero errors on PostgreSQL/MSSQL,
  yields NULL/warning on MySQL/SQLite).
- `boolean/waf-comment` — `/**/AND/**/` comment-space evasion for
  naive space/keyword filters.
- `boolean/numeric-paren`, `boolean/numeric-comment` — numeric
  closings.

Lab proof (real SQLite): `/or-search`, `/dq-search`, `/waf-search`
each confirm at 95 via their intended family; `--deep` on the safe
surface stays 0. Internal benchmark: 28/28, recall 17/17, 0 false
positives on 9 negatives.

## Reviewed and not adopted (yet)

- UNION canary / column-count probing: strong proof, but moves
  toward exploitation; needs a careful detection-only design.
- Per-DBMS timing: added in v1.10.0 (MySQL SLEEP, PostgreSQL
  pg_sleep, MSSQL WAITFOR DELAY, SQLite LIKE/HEX/RANDOMBLOB, in
  that order until one confirms; Oracle DBMS_LOCK not included).
- Tamper/encoding layers (charencode, randomcase, unicode
  normalization): only worth it with a WAF in the loop to measure.
- Header/cookie injection surfaces, polyglots, OAST: out of the
  current parameter model.

## v1.14 (research agents, boolean/identifier)

Rebalanced closings without comment (`') AND ('1'='1`, LIKE and
double-paren variants), `-- -` instead of `-- ` everywhere, OR
promotion when quote_error proves SQL parsing, one probable closing
pair when errors are suppressed, identifier direction pairs
(bare/backtick/bracket/double-quote), LIMIT CASE pair gated by
parameter name. Error-canary per DBMS and UNION canary implemented in v1.15
(--deep, score<70; error-canary also needs quote_error).
