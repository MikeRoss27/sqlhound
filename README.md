<div align="center">

```text
███████╗ ██████╗ ██╗     ██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗
██╔════╝██╔═══██╗██║     ██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗
███████╗██║   ██║██║     ███████║██║   ██║██║   ██║██╔██╗ ██║██║  ██║
╚════██║██║▄▄ ██║██║     ██╔══██║██║   ██║██║   ██║██║╚██╗██║██║  ██║
███████║╚██████╔╝███████╗██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝
╚══════╝ ╚══▀▀═╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝
```

# sqlhound

**Differential SQL injection detection scanner for modern web surfaces.**
GraphQL · ORM leak · second-order · multi-identity · replayable proof.

[![CI](https://github.com/MikeRoss27/sqlhound/actions/workflows/ci.yml/badge.svg)](https://github.com/MikeRoss27/sqlhound/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.82%2B-orange)](https://www.rust-lang.org)
[![Version](https://img.shields.io/badge/version-1.28.1-blue)](#)
[![Benchmark](https://img.shields.io/badge/lab%20benchmark-47%2F47-brightgreen)](docs/benchmark.md)
[![False positives](https://img.shields.io/badge/false%20positives-0%2F10-brightgreen)](docs/benchmark.md)

[Install](#install) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Features](#features) · [Benchmarks](#benchmarks) · [Français](docs/lang/README.fr.md)

</div>

> ⚠️ Only use on systems you are authorized to test. Non-localhost
> targets require `--authorized`.

## <img src="docs/assets/icons/icon-hound.png" width="28"> Why sqlhound

Classic SQLi scanners were built for extraction. Modern applications
hide injection behind GraphQL input objects, ORM operator leaks,
dynamic sort identifiers, stored second-order flows and tenant
scoping. sqlhound is a **detection-first** scanner: a finding is only
strong when a true/false pair reproduces A/B/A/B against a stable
baseline, and every confirmation ships with **replayable proof**
(baseline/true/false curl commands, secrets redacted).

## Install

Linux / macOS, one line:

```bash
curl -fsSL https://raw.githubusercontent.com/MikeRoss27/sqlhound/main/install.sh | sh
```

From source:

```bash
cargo install --git https://github.com/MikeRoss27/sqlhound sqlhound
```

## Quick start

```bash
sqlhound scan 'http://127.0.0.1:8080/search?q=books'
sqlhound crawl http://127.0.0.1:8080/
sqlhound discover http://127.0.0.1:8080/
sqlhound scan http://127.0.0.1:8080/api/search --data-json='{"q":"books"}' --orm-probes
sqlhound doctor
```

## <img src="docs/assets/icons/icon-oracle.png" width="28"> How it works

![How sqlhound works](docs/assets/how-it-works.png)

1. 🎯 **Surface discovery** — crawler with URL templates and priority
   frontier, JS bundle mining, OpenAPI, GraphQL introspection, SPA routes.
2. 🔍 **Differential oracle** — adaptive context inference
   (string/numeric/identifier), closing-context pairs, junk-control
   false-positive guard, response clustering.
3. 🧪 **Modern families** — ORM leak, GraphQL `where`/`orderBy`,
   second-order canary graph, multi-identity, text-to-SQL canaries.
4. 📋 **Replayable proof** — baseline/true/false curl in JSON and
   Markdown reports, credentials redacted.

## Features

| Area | Coverage |
|---|---|
| 🧬 Oracle | boolean A/B/A/B, OR pairs, LIKE/paren/comment closings, rebalanced closings, conditional errors |
| 🆔 Identifiers | sort/orderBy direction, alias-list, backtick/bracket/double-quote, LIMIT CASE |
| 🗄️ ORM | `$eq/$ne`, `equals/contains`, `__exact/__contains`, `in/not`, OR combinator, cast key, PostgREST grammar, relational + cross-tenant canaries |
| ◈ GraphQL | variables, inline arguments, `where`/`orderBy` input objects from introspection |
| ♻️ Second-order | stored payload matrix, automatic canary graph, numeric stored-ID (`--so-id`) |
| 👥 Identity | multi-identity differential, tenant A/B, admin trigger |
| 🤖 AI surfaces | text-to-SQL canary differential, capped POSSIBLE |
| ⏱️ Timing | MySQL/PostgreSQL/MSSQL/SQLite, robust statistics |
| 🛡️ Evasion | `--deep` families, tamper transforms, `--waf-probe` fingerprint with measured tamper choice, WAF backoff, proxy, OOB listener |
| 🧰 CLI | profiles, request budget, config file, persistent app model (`--app-model`, no cookies stored), progress bar, rotating banners, JSON output, exit codes |

## <img src="docs/assets/icons/icon-proof.png" width="28"> Benchmarks

Internal lab: **47/47 scenarios, recall 34/34, 0 false positives** on
10 safe surfaces ([docs/benchmark.md](docs/benchmark.md)).

External smoke benchmark vs sqlmap and Ghauri on DVWA, WebGoat and
Juice Shop, with honest limits:
[docs/external-benchmark.md](docs/external-benchmark.md).
Head-to-head vs injekt (detection, requests counted by proxy):
[docs/benchmark-injekt.md](docs/benchmark-injekt.md).

## Documentation

- [Architecture](docs/architecture.md) · [Crawler](docs/crawler.md) ·
  [Payloads 2026](docs/payloads-2026.md) · [Roadmap](docs/roadmap.md) ·
  [CLI plan](docs/cli-plan.md)

## Keywords

SQL injection scanner, SQLi detection, differential oracle, GraphQL
injection, ORM injection, second-order SQL injection, bug bounty,
pentest tool, Rust security tool, sqlmap alternative, Ghauri alternative.
