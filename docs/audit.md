# Codebase audit — 2026-12-10

Scope: 9,537 lines of Rust. `cargo clippy --all-targets -- -D warnings`
clean, 38/38 tests.

## Fixed

- Inert `--extract` flag removed (config, parser, help, test literals):
  it promised extraction that was never implemented.
- Production `unwrap()` removed: JSON key serialization
  (`target/mod.rs`), OOB listener mutex (`scanner/mod.rs`),
  second-order config access now returns an error instead of panicking.
- Broken pipe (`sqlhound --help | head`) exits quietly instead of
  panicking on `println!`.
- Version string single-sourced from `CARGO_PKG_VERSION` in the
  `version` command and `--version` flag (banner literals remain).

## Known, accepted

- Clippy pedantic reports ~140 style warnings (map/unwrap_or,
  format push, redundant closures, casts). No correctness issue;
  fix opportunistically, do not churn.
- Large functions: `app::run` (~725 lines), parser (~493). Split when
  next touched, not for its own sake.
- 185 `clone()` calls: mostly task/target ownership across threads;
  measured cost is negligible next to network delay.
- Config file parsing silently ignores invalid values (falls back to
  defaults) — deliberate, doctor shows effective config presence.
