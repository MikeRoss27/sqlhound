# CLI improvement plan

Goal: sqlhound should feel like a reference tool in the first ten
seconds and stay scriptable in CI. Ranked by impact per effort.

## Done

- Rotating banners per run (BBS scene gradient, braille dot-matrix,
  ansi_shadow), persistent counter in `~/.cache/sqlhound`, plain
  fallback without color, absent in JSON/quiet.
- Progress bar on stderr (TTY only) and `--profile
  stealth|balanced|aggressive` presets (v1.18.0).
- Subcommands, per-command help, did-you-mean, completions,
  `--json`, `--quiet`, `--verbose`, exit codes 0/3/2/1.

## Next, ranked

2. **Config file** `~/.config/sqlhound/config.toml`: default delay,
   threads, headers, authorized hosts. CLI flags override.
4. **`sqlhound doctor`**: checks version, cache dir, proxy, render
   command, target reachability before a long run.
5. **Findings table mode** `--format table` for terminal triage,
   sorted by score, one line per surface.
6. **Watch mode** `--watch` re-scans on interval and diffs findings
   against the app model, printing only changes.
7. **Shell completions install** helper printing the exact line to
   add per shell instead of dumping the script.
8. **Man page** generation from help texts.
9. **Color themes** `--theme scene|mono|contrast` for accessibility
   and light terminals; respect `NO_COLOR` already.
10. **Interactive triage** `--interactive`: after scan, walk LIKELY
    findings, show proof, copy curl to clipboard on keypress.

## Non-goals

- Full TUI dashboard: heavy, breaks piping, low value vs table mode.
- Banner animation: rotation per run is enough; no flicker in logs.
