# Architecture

sqlhound is a library crate with a thin binary entry point
(`src/main.rs` only calls `sqlhound::run()`).

```text
src/
  main.rs               binary entry point
  lib.rs                crate root, module map, internal prelude
  app.rs                orchestration: parse -> discover -> scan -> report
  config.rs             runtime configuration shared by every command
  http.rs               HTTP primitives, Burp-style raw request import
  oracle.rs             fingerprinting, clustering, adaptive context, timing
  report.rs             findings, terminal UI, JSON/Markdown reports
  cli/
    mod.rs
    help.rs             help texts, completions, argument preprocessing
    parse.rs            argument parsing and validation into Config
  target/
    mod.rs              URLs, parameters, request bodies
    graphql.rs          GraphQL envelopes, variables, inline arguments
  scanner/
    mod.rs              transport and shared probe plumbing
    probes.rs           adaptive boolean/order oracle
    orm.rs              ORM operator, relation and cross-tenant probes
    identity.rs         alternate identities without credential mixing
    second_order.rs     stored-payload templates
    canary.rs           automatic store -> trigger canary graph
  discovery/
    mod.rs              same-origin crawler, links and forms
    js.rs               JS bundle and inline-script endpoint mining
    openapi.rs          OpenAPI JSON ingestion
    graphql.rs          GraphQL introspection tasks
    api.rs              API discovery orchestration
```

Tests are colocated with the module they cover (`#[cfg(test)] mod tests`
at the bottom of each file). The local lab lives in `lab/lab.py` and the
raw-request examples in `examples/`.
