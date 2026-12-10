//! sqlhound — differential SQLi detection, not data extraction.
//!
//! Design goal vs classic blind scanners: fewer false positives on modern
//! surfaces (dynamic identifiers, boolean oracles, type confusion) by
//! requiring a reproducible A/B/A/B differential before calling a finding.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use serde_json::Value;

#[derive(Debug, Clone)]
struct Url {
    scheme: String,
    host: String,
    port: u16,
    path: String,
    params: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
enum PathSeg {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone, PartialEq)]
enum Location {
    Query(usize),
    Json(Vec<PathSeg>),
    Form(usize),
    /// Byte span of a string literal inside a GraphQL query document.
    GraphQLInline(usize, usize),
}

#[derive(Debug, Clone)]
struct TargetParam {
    /// Display name: query/form name, or dotted JSON path (filter.q, items[0].name).
    name: String,
    /// Leaf name used for identifier detection and --param matching.
    leaf: String,
    value: String,
    location: Location,
}

impl TargetParam {
    fn label(&self) -> String {
        match &self.location {
            Location::Query(_) => format!("{} [query]", self.name),
            Location::Json(_) => format!("{} [json]", self.name),
            Location::Form(_) => format!("{} [form]", self.name),
            Location::GraphQLInline(_, _) => format!("{} [graphql-inline]", self.name),
        }
    }

    fn matches(&self, only: &str) -> bool {
        only == self.name || only == self.leaf
    }
}

#[derive(Debug, Clone)]
enum BodyKind {
    Json(Value),
    /// GraphQL envelope {query, variables, operationName?}. Scalar fields
    /// under `variables` and inline string arguments in the query document
    /// are probed; everything else in the document is preserved.
    GraphQL(Value),
    Form(Vec<(String, String)>),
    /// Opaque body imported from a raw request; preserved verbatim while
    /// query parameters are probed.
    Raw(String, String),
}

impl BodyKind {
    fn label(&self) -> &'static str {
        match self {
            BodyKind::Json(_) => "JSON",
            BodyKind::GraphQL(_) => "GraphQL",
            BodyKind::Form(_) => "form",
            BodyKind::Raw(_, _) => "raw body",
        }
    }
}

#[derive(Debug, Clone)]
struct Response {
    status: u16,
    body: String,
    elapsed_ms: u128,
}

#[derive(Debug, Clone)]
struct Fingerprint {
    status: u16,
    len: usize,
    tokens: Vec<String>,
    /// Volatile-masked tokens for clustering: numbers, long hex and id-like
    /// tokens collapsed so timestamps/request-ids/counters do not split a
    /// baseline cluster. Raw tokens stay authoritative for oracles (the
    /// order oracle needs real ids).
    cluster_tokens: Vec<String>,
    elapsed_ms: u128,
}

#[derive(Debug, Default)]
struct Finding {
    param: String,
    score: i32,
    evidence: Vec<String>,
}

/// Second-order matrix: a store request template containing {{payload}}
/// and a trigger request template containing {{canary}}. The trigger
/// response must echo the canary marker (report/export/listing) for the
/// oracle to be observable.
struct SecondOrder {
    store_template: String,
    trigger_template: String,
    scheme: Option<String>,
    wait_ms: u64,
    poll: usize,
}

struct Config {
    url: Url,
    method: String,
    body: Option<BodyKind>,
    headers: Vec<(String, String)>,
    cookies: Vec<String>,
    insecure: bool,
    only_param: Option<String>,
    authorized: bool,
    orm_probes: bool,
    orm_relations: Vec<RelationSpec>,
    orm_relation_root: Vec<String>,
    cross_canaries: Vec<RelationSpec>,
    tenant_b_headers: Vec<(String, String)>,
    tenant_b_cookies: Vec<String>,
    second_order: Option<SecondOrder>,
    allow_timing: bool,
    delay_ms: u64,
    repeats: usize,
    out: Option<String>,
    json_output: bool,
    quiet: bool,
    verbose: bool,
    color: Option<bool>,
    crawl: bool,
    crawl_depth: usize,
    crawl_max_pages: usize,
    canary_graph: bool,
    api_discovery: bool,
    /// Alternate trigger identity (--so-trigger-header/cookie), shared by
    /// second-order templates and the canary graph (admin trigger).
    trigger_headers: Vec<(String, String)>,
    trigger_cookies: Vec<String>,
    command: CommandKind,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum CommandKind {
    Legacy,
    Scan,
    Crawl,
    Discover,
    Canary,
    SecondOrder,
}

impl CommandKind {
    fn name(&self) -> &'static str {
        match self {
            CommandKind::Legacy => "legacy",
            CommandKind::Scan => "scan",
            CommandKind::Crawl => "crawl",
            CommandKind::Discover => "discover",
            CommandKind::Canary => "canary",
            CommandKind::SecondOrder => "second-order",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "scan" => Some(CommandKind::Scan),
            "crawl" => Some(CommandKind::Crawl),
            "discover" | "api" => Some(CommandKind::Discover),
            "canary" | "graph" => Some(CommandKind::Canary),
            "second-order" | "so" => Some(CommandKind::SecondOrder),
            _ => None,
        }
    }
}

const CLI_COMMANDS: &[&str] = &[
    "scan", "crawl", "discover", "canary", "second-order",
    "help", "version", "completions",
];

const CLI_VALUE_FLAGS: &[&str] = &[
    "--url", "-u", "--json-body", "--data-json", "--form-body", "--data-form",
    "--graphql-query", "--gql-query", "--graphql-variables",
    "--graphql-operation-name", "--header", "-H", "--cookie", "-b",
    "--request-file", "--scheme", "--param", "--orm-relation",
    "--orm-relation-root", "--orm-cross-canary", "--tenant-b-cookie",
    "--tenant-b-header", "--so-store-file", "--store", "--so-trigger-file",
    "--trigger", "--so-wait-ms", "--so-poll", "--so-trigger-cookie",
    "--trigger-cookie", "--so-trigger-header", "--trigger-header",
    "--delay-ms", "--delay", "--repeats", "--out", "-o",
    "--crawl-depth", "--depth", "--crawl-max-pages", "--max-pages",
];

const CLI_BOOLEAN_FLAGS: &[&str] = &[
    "--help", "-h", "--version", "-V", "--insecure", "--authorized",
    "--orm-probes", "--allow-timing", "--json", "--quiet", "-q",
    "--verbose", "-v", "--crawl", "--canary-graph", "--api-discovery",
    "--color", "--no-color",
];

fn usage() -> &'static str {
    r#"sqlhound 1.7.0 — differential SQLi detection, no extraction

USAGE:
  sqlhound <COMMAND> [OPTIONS]
  sqlhound [GLOBAL OPTIONS] <COMMAND> [OPTIONS]
  sqlhound --url <URL> [OPTIONS]          legacy flag mode (still supported)

COMMANDS:
  scan <URL>          scan one target (query, JSON/form body, GraphQL,
                      raw request file, ORM relations)
  crawl <URL>         crawl same-origin pages, scan links and forms
  discover <URL>      crawl + API discovery (JS bundles, OpenAPI JSON,
                      GraphQL introspection); alias: api
  canary <URL>        automatic canary graph store -> trigger
                      (WRITES markers; alias: graph)
  second-order        stored-payload matrix from templates; alias: so
  completions <SHELL> print shell completions (bash, zsh, fish)
  help [COMMAND]      show help for a command
  version             show version

EXAMPLES:
  sqlhound scan 'http://127.0.0.1:18080/search?q=books'
  sqlhound scan http://127.0.0.1:18080/api/search --data-json='{"q":"books"}'
  sqlhound crawl http://127.0.0.1:18080/ --depth 3 --max-pages 100
  sqlhound discover http://127.0.0.1:18080/
  sqlhound canary http://127.0.0.1:18080/ -b 'session=user' --trigger-cookie 'session=admin'
  sqlhound second-order --store examples/so-store.http --trigger examples/so-trigger.http
  sqlhound --json scan 'http://127.0.0.1:18080/search?q=books'

GLOBAL OPTIONS:
  --json                    machine-readable JSON on stdout
  --quiet, -q               only likely/possible findings and summary
  --verbose, -v             show evidence for clean findings too
  --color / --no-color      force or disable ANSI colors
  --authorized              required for non-localhost targets
  --insecure                accept self-signed TLS certificates (lab)
  --help, -h                show help (per command when after a command)
  --version, -V             show version

Run 'sqlhound help <COMMAND>' for command options.
Value flags accept both '--flag value' and '--flag=value'.

EXIT CODES: 0 clean, 3 likely injectable, 2 usage error, 1 runtime error"#
}

fn command_usage(command: CommandKind) -> String {
    let common = r#"
COMMON OPTIONS:
  -H, --header 'K: V'       extra header, repeatable
  -b, --cookie 'a=1; b=2'   cookie value, repeatable
  --param NAME              test only this parameter (name, leaf, or path)
  --orm-probes              ORM operator/lookup probes
  --allow-timing            bounded timing probes (off by default)
  --delay-ms, --delay N     delay between requests (default 150)
  --repeats N               A/B repetitions (default 2)
  --authorized              required for non-localhost targets
  --insecure                accept self-signed TLS certificates (lab)
  --json                    machine-readable JSON on stdout
  --quiet, -q               only likely/possible findings and summary
  --verbose, -v             show evidence for clean findings too
  --color / --no-color      force or disable ANSI colors
  -o, --out FILE            write a Markdown report
  --help, -h                show this help"#;
    match command {
        CommandKind::Scan => format!(r#"sqlhound scan — scan one target

USAGE:
  sqlhound scan <URL> [OPTIONS]
  sqlhound scan --request-file <FILE> [OPTIONS]

TARGET:
  <URL>                     positional target URL (or -u/--url)
  --json-body, --data-json JSON
                            POST JSON object; nested scalar fields by path
  --form-body, --data-form DATA
                            POST form data (a=1&b=2)
  --graphql-query, --gql-query Q
                            POST GraphQL document; variables and inline
                            string arguments are probed
  --graphql-variables JSON  GraphQL variables object (default {{}})
  --graphql-operation-name NAME
  --request-file FILE       import raw HTTP request (Burp-style)
  --scheme http|https       scheme for raw request files
  --orm-relation P=V        relational ORM probe: relation.field=canary
  --orm-relation-root P     JSON path for relation filters (e.g. filter)
  --orm-cross-canary P=V    other tenant canary for the same relation
  --tenant-b-cookie 'a=1'   second tenant identity cookie, repeatable
  --tenant-b-header 'K: V'  second tenant identity header, repeatable
{common}

EXAMPLES:
  sqlhound scan 'http://127.0.0.1:18080/search?q=books'
  sqlhound scan http://127.0.0.1:18080/graphql --gql-query '{{search(q:"books"){{id}}}}'
  sqlhound scan --request-file examples/private-search.http"#),
        CommandKind::Crawl => format!(r#"sqlhound crawl — crawl same-origin pages, scan links and forms

USAGE:
  sqlhound crawl <URL> [OPTIONS]

OPTIONS:
  --depth, --crawl-depth N        crawl depth (default 2)
  --max-pages, --crawl-max-pages N
                                  crawl page cap (default 50)
{common}

EXAMPLE:
  sqlhound crawl http://127.0.0.1:18080/ --depth 3"#),
        CommandKind::Discover => format!(r#"sqlhound discover — crawl + API surface discovery (alias: api)

USAGE:
  sqlhound discover <URL> [OPTIONS]

Mines same-origin JS bundles and inline scripts for API endpoints,
ingests OpenAPI JSON, and introspects GraphQL query fields
(mutations and DELETE are never probed).

OPTIONS:
  --depth, --crawl-depth N        crawl depth (default 2)
  --max-pages, --crawl-max-pages N
                                  crawl page cap (default 50)
{common}

EXAMPLE:
  sqlhound discover http://127.0.0.1:18080/"#),
        CommandKind::Canary => format!(r#"sqlhound canary — automatic canary graph (alias: graph)

USAGE:
  sqlhound canary <URL> [OPTIONS]

Plants markers in POST text/textarea form fields (WRITES data),
re-crawls to find where they resurface, then runs the
benign/true/false/error matrix per store -> trigger edge.
Stores use the base identity; with a trigger identity, trigger
pages are also crawled and confirmed under that (admin) identity.

OPTIONS:
  --trigger-cookie 'a=1'    trigger identity cookie, repeatable
  --trigger-header 'K: V'   trigger identity header, repeatable
  --depth, --crawl-depth N        crawl depth (default 2)
  --max-pages, --crawl-max-pages N
                                  crawl page cap (default 50)
{common}

EXAMPLE:
  sqlhound canary http://127.0.0.1:18080/ -b 'session=user' --trigger-cookie 'session=admin'"#),
        CommandKind::SecondOrder => format!(r#"sqlhound second-order — stored-payload matrix (alias: so)

USAGE:
  sqlhound second-order --store <FILE> --trigger <FILE> [OPTIONS]

OPTIONS:
  --store, --so-store-file FILE
                            store template containing {{{{payload}}}}
  --trigger, --so-trigger-file FILE
                            trigger template containing {{{{canary}}}}
  --trigger-cookie 'a=1'    trigger identity cookie, repeatable
  --trigger-header 'K: V'   trigger identity header, repeatable
  --so-wait-ms N            wait between store and trigger (async jobs)
  --so-poll N               trigger polls for the canary marker (default 3)
  --scheme http|https       scheme for raw request files
{common}

EXAMPLE:
  sqlhound second-order --store examples/so-store.http --trigger examples/so-trigger.http"#),
        CommandKind::Legacy => usage().to_string(),
    }
}

fn shell_completions(shell: &str) -> Result<String, String> {
    let commands = CLI_COMMANDS.join(" ");
    let flags = CLI_VALUE_FLAGS.iter()
        .chain(CLI_BOOLEAN_FLAGS.iter())
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    match shell {
        "bash" => Ok(format!(r#"# bash completion for sqlhound
_sqlhound() {{
    local cur="${{COMP_WORDS[COMP_CWORD]}}"
    COMPREPLY=( $(compgen -W "{commands} {flags}" -- "$cur") )
}}
complete -F _sqlhound sqlhound
"#)),
        "zsh" => Ok(format!(r#"#compdef sqlhound
_sqlhound() {{
    local -a commands flags
    commands=({commands})
    flags=({flags})
    _arguments '*: :($commands $flags)'
}}
_sqlhound "$@"
"#)),
        "fish" => {
            let mut out = format!(
                "complete -c sqlhound -n __fish_use_subcommand -a '{commands}'\n"
            );
            for flag in CLI_VALUE_FLAGS.iter().chain(CLI_BOOLEAN_FLAGS.iter()) {
                if let Some(long) = flag.strip_prefix("--") {
                    out.push_str(&format!("complete -c sqlhound -l {long}\n"));
                } else if let Some(short) = flag.strip_prefix('-') {
                    out.push_str(&format!("complete -c sqlhound -s {short}\n"));
                }
            }
            Ok(out)
        }
        other => Err(format!(
            "unknown shell '{other}' for completions (expected bash, zsh or fish)"
        )),
    }
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i];
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur.push((prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost));
        }
        prev = cur;
    }
    prev[b.len()]
}

fn suggest<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str> {
    candidates.iter()
        .map(|candidate| (levenshtein(input, candidate), *candidate))
        .filter(|(distance, candidate)| {
            *distance <= 2 || candidate.starts_with(input) || input.starts_with(candidate)
        })
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, candidate)| candidate)
}

fn unknown_cli_error(kind: &str, input: &str, candidates: &[&str]) -> String {
    match suggest(input, candidates) {
        Some(candidate) => format!(
            "unknown {kind} '{input}'; did you mean '{candidate}'?"
        ),
        None => format!("unknown {kind} '{input}'"),
    }
}

/// Expand --flag=value into --flag value for known value flags.
fn expand_flag_equals(args: Vec<String>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for arg in args {
        if let Some((flag, value)) = arg.split_once('=') {
            if CLI_VALUE_FLAGS.contains(&flag) {
                out.push(flag.to_string());
                out.push(value.to_string());
                continue;
            }
            if CLI_BOOLEAN_FLAGS.contains(&flag) {
                return Err(format!("flag '{flag}' does not take a value"));
            }
        }
        out.push(arg);
    }
    Ok(out)
}

enum CliAction {
    Run(CommandKind, Vec<String>),
    Print(String),
}

/// Resolve help/version/completions, the subcommand (possibly after
/// global boolean flags), and --flag=value syntax.
fn preprocess_cli_args(raw: Vec<String>) -> Result<CliAction, String> {
    let mut args = expand_flag_equals(raw)?;
    if let Some(first) = args.first().map(|s| s.as_str()) {
        match first {
            "help" => {
                return match args.get(1).map(|s| s.as_str()) {
                    None => Ok(CliAction::Print(usage().to_string())),
                    Some("completions") => Ok(CliAction::Print(
                        "sqlhound completions <SHELL>\n\nPrint shell completions for bash, zsh or fish.\n\nEXAMPLE:\n  sqlhound completions bash > ~/.local/share/bash-completion/completions/sqlhound".to_string(),
                    )),
                    Some(name) => match CommandKind::from_name(name) {
                        Some(command) => Ok(CliAction::Print(command_usage(command))),
                        None => Err(unknown_cli_error("command", name, CLI_COMMANDS)),
                    },
                };
            }
            "version" => return Ok(CliAction::Print("sqlhound 1.7.0".to_string())),
            "completions" => {
                let shell = args.get(1)
                    .ok_or("completions needs a shell: bash, zsh or fish")?;
                if args.len() > 2 {
                    return Err("completions takes exactly one shell argument".into());
                }
                return Ok(CliAction::Print(shell_completions(shell)?));
            }
            _ => {}
        }
    }
    // Global boolean flags may precede the subcommand.
    let mut idx = 0;
    while idx < args.len() && CLI_BOOLEAN_FLAGS.contains(&args[idx].as_str()) {
        idx += 1;
    }
    if idx < args.len() {
        if let Some(command) = CommandKind::from_name(&args[idx]) {
            args.remove(idx);
            return Ok(CliAction::Run(command, args));
        }
        let token = &args[idx];
        if !token.starts_with('-')
            && !token.starts_with("http://")
            && !token.starts_with("https://")
        {
            return Err(unknown_cli_error("command", token, CLI_COMMANDS));
        }
    }
    Ok(CliAction::Run(CommandKind::Legacy, args))
}

fn parse_args() -> Result<Config, String> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let (command, args) = match preprocess_cli_args(raw_args)? {
        CliAction::Print(text) => {
            println!("{text}");
            std::process::exit(0);
        }
        CliAction::Run(command, args) => (command, args),
    };
    let mut url_s: Option<String> = None;
    let mut json_s: Option<String> = None;
    let mut form_s: Option<String> = None;
    let mut graphql_query: Option<String> = None;
    let mut graphql_variables: Option<String> = None;
    let mut graphql_operation: Option<String> = None;
    let mut request_file: Option<String> = None;
    let mut scheme: Option<String> = None;
    let mut so_store_file: Option<String> = None;
    let mut so_trigger_file: Option<String> = None;
    let mut so_wait_ms: u64 = 0;
    let mut so_poll: usize = 3;
    let mut cfg = Config {
        url: Url { scheme: "http".into(), host: String::new(), port: 80, path: "/".into(), params: vec![] },
        method: String::new(),
        body: None,
        headers: vec![],
        cookies: vec![],
        insecure: false,
        only_param: None,
        authorized: false,
        orm_probes: false,
        orm_relations: vec![],
        orm_relation_root: vec![],
        cross_canaries: vec![],
        tenant_b_headers: vec![],
        tenant_b_cookies: vec![],
        second_order: None,
        allow_timing: false,
        delay_ms: 150,
        repeats: 2,
        out: None,
        json_output: false,
        quiet: false,
        verbose: false,
        color: None,
        crawl: matches!(command, CommandKind::Crawl | CommandKind::Discover | CommandKind::Canary),
        crawl_depth: 2,
        crawl_max_pages: 50,
        canary_graph: command == CommandKind::Canary,
        api_discovery: command == CommandKind::Discover,
        trigger_headers: vec![],
        trigger_cookies: vec![],
        command,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => { println!("{}", command_usage(command)); std::process::exit(0); }
            "--version" | "-V" => { println!("sqlhound 1.7.0"); std::process::exit(0); }
            "--url" | "-u" => { i += 1; url_s = Some(args.get(i).ok_or("--url needs a value")?.clone()); }
            "--json-body" | "--data-json" => { i += 1; json_s = Some(args.get(i).ok_or("--json-body needs a value")?.clone()); }
            "--form-body" | "--data-form" => { i += 1; form_s = Some(args.get(i).ok_or("--form-body needs a value")?.clone()); }
            "--graphql-query" | "--gql-query" => { i += 1; graphql_query = Some(args.get(i).ok_or("--graphql-query needs a value")?.clone()); }
            "--graphql-variables" => { i += 1; graphql_variables = Some(args.get(i).ok_or("--graphql-variables needs a value")?.clone()); }
            "--graphql-operation-name" => { i += 1; graphql_operation = Some(args.get(i).ok_or("--graphql-operation-name needs a value")?.clone()); }
            "--header" | "-H" => {
                i += 1;
                let h = args.get(i).ok_or("--header needs a value")?;
                let (k, v) = h.split_once(':').ok_or("--header must look like 'Name: value'")?;
                cfg.headers.push((k.trim().to_string(), v.trim().to_string()));
            }
            "--cookie" | "-b" => {
                i += 1;
                let c = args.get(i).ok_or("--cookie needs a value like 'session=abc'")?.trim().trim_end_matches(';').trim();
                if !c.contains('=') || c.contains('\n') || c.contains('\r') {
                    return Err("--cookie must look like 'name=value' or 'a=1; b=2'".into());
                }
                cfg.cookies.push(c.to_string());
            }
            "--request-file" => { i += 1; request_file = Some(args.get(i).ok_or("--request-file needs a file path")?.clone()); }
            "--scheme" => {
                i += 1;
                let v = args.get(i).ok_or("--scheme needs http or https")?.to_ascii_lowercase();
                if v != "http" && v != "https" {
                    return Err("--scheme must be http or https".into());
                }
                scheme = Some(v);
            }
            "--insecure" => cfg.insecure = true,
            "--param" => { i += 1; cfg.only_param = Some(args.get(i).ok_or("--param needs a value")?.clone()); }
            "--authorized" => cfg.authorized = true,
            "--orm-probes" => cfg.orm_probes = true,
            "--orm-relation" => {
                i += 1;
                let spec = args.get(i).ok_or("--orm-relation needs a value like customer.email=alice@example.test")?;
                cfg.orm_relations.push(parse_relation_spec(spec)?);
            }
            "--orm-relation-root" => {
                i += 1;
                let root = args.get(i).ok_or("--orm-relation-root needs a value like filter")?;
                cfg.orm_relation_root = root.split('.').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
            }
            "--orm-cross-canary" => {
                i += 1;
                let spec = args.get(i).ok_or("--orm-cross-canary needs a value like customer.email=bob@example.test")?;
                cfg.cross_canaries.push(parse_relation_spec(spec)?);
            }
            "--tenant-b-header" => {
                i += 1;
                let h = args.get(i).ok_or("--tenant-b-header needs a value")?;
                let (k, v) = h.split_once(':').ok_or("--tenant-b-header must look like 'Name: value'")?;
                cfg.tenant_b_headers.push((k.trim().to_string(), v.trim().to_string()));
            }
            "--tenant-b-cookie" => {
                i += 1;
                let c = args.get(i).ok_or("--tenant-b-cookie needs a value like 'session=abc'")?.trim().trim_end_matches(';').trim();
                if !c.contains('=') || c.contains('\n') || c.contains('\r') {
                    return Err("--tenant-b-cookie must look like 'name=value' or 'a=1; b=2'".into());
                }
                cfg.tenant_b_cookies.push(c.to_string());
            }
            "--so-store-file" | "--store" => { i += 1; so_store_file = Some(args.get(i).ok_or("--so-store-file needs a file path")?.clone()); }
            "--so-trigger-file" | "--trigger" => { i += 1; so_trigger_file = Some(args.get(i).ok_or("--so-trigger-file needs a file path")?.clone()); }
            "--so-wait-ms" => { i += 1; so_wait_ms = args.get(i).ok_or("--so-wait-ms needs a value")?.parse().map_err(|_| "invalid --so-wait-ms")?; }
            "--so-poll" => { i += 1; so_poll = args.get(i).ok_or("--so-poll needs a value")?.parse().map_err(|_| "invalid --so-poll")?; }
            "--so-trigger-header" | "--trigger-header" => {
                i += 1;
                let h = args.get(i).ok_or("--so-trigger-header needs a value")?;
                let (k, v) = h.split_once(':').ok_or("--so-trigger-header must look like 'Name: value'")?;
                cfg.trigger_headers.push((k.trim().to_string(), v.trim().to_string()));
            }
            "--so-trigger-cookie" | "--trigger-cookie" => {
                i += 1;
                let c = args.get(i).ok_or("--so-trigger-cookie needs a value like 'session=abc'")?.trim().trim_end_matches(';').trim();
                if !c.contains('=') || c.contains('\n') || c.contains('\r') {
                    return Err("--so-trigger-cookie must look like 'name=value' or 'a=1; b=2'".into());
                }
                cfg.trigger_cookies.push(c.to_string());
            }
            "--allow-timing" => cfg.allow_timing = true,
            "--delay-ms" | "--delay" => { i += 1; cfg.delay_ms = args.get(i).ok_or("--delay-ms needs a value")?.parse().map_err(|_| "invalid --delay-ms")?; }
            "--repeats" => { i += 1; cfg.repeats = args.get(i).ok_or("--repeats needs a value")?.parse().map_err(|_| "invalid --repeats")?; }
            "--out" | "-o" => { i += 1; cfg.out = Some(args.get(i).ok_or("--out needs a value")?.clone()); }
            "--json" => cfg.json_output = true,
            "--quiet" | "-q" => cfg.quiet = true,
            "--verbose" | "-v" => cfg.verbose = true,
            "--crawl" => cfg.crawl = true,
            "--canary-graph" => cfg.canary_graph = true,
            "--api-discovery" => cfg.api_discovery = true,
            "--crawl-depth" | "--depth" => { i += 1; cfg.crawl_depth = args.get(i).and_then(|v| v.parse().ok()).ok_or("--crawl-depth needs a number")?; }
            "--crawl-max-pages" | "--max-pages" => { i += 1; cfg.crawl_max_pages = args.get(i).and_then(|v| v.parse().ok()).ok_or("--crawl-max-pages needs a number")?; }
            "--color" => cfg.color = Some(true),
            "--no-color" => cfg.color = Some(false),
            "--" => {}
            other if (other.starts_with("http://") || other.starts_with("https://"))
                && url_s.is_none() =>
            {
                url_s = Some(other.to_string());
            }
            other if other.starts_with('-') => {
                let flag = other.split('=').next().unwrap_or(other);
                let mut candidates: Vec<&str> = CLI_VALUE_FLAGS.to_vec();
                candidates.extend(CLI_BOOLEAN_FLAGS.iter().cloned());
                return Err(unknown_cli_error("flag", flag, &candidates));
            }
            other => {
                return Err(unknown_cli_error("argument", other, CLI_COMMANDS));
            }
        }
        i += 1;
    }
    let had_url = url_s.is_some();
    if scheme.is_some() && request_file.is_none() && so_store_file.is_none() {
        return Err("--scheme only applies with --request-file or --so-store-file".into());
    }
    if let Some(path) = &request_file {
        if url_s.is_some() || json_s.is_some() || form_s.is_some() || graphql_query.is_some() {
            return Err("--request-file cannot be combined with --url, --json-body, --form-body or --graphql-query".into());
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read --request-file {path}: {e}"))?;
        let raw = parse_raw_request(&text, scheme.as_deref())?;
        cfg.url = raw.url;
        cfg.method = raw.method;
        cfg.body = raw.body;
        // Imported headers first; explicit --header values are appended after.
        let mut headers = raw.headers;
        headers.extend(cfg.headers.drain(..));
        cfg.headers = headers;
    } else if url_s.is_none() && so_store_file.is_some() {
        // Standalone second-order mode: target comes from the templates.
        cfg.url = Url { scheme: "http".into(), host: "127.0.0.1".into(), port: 80, path: "/second-order".into(), params: vec![] };
        cfg.method = "second-order".into();
    } else {
        let url_s = url_s.ok_or_else(|| command_usage(command))?;
        cfg.url = parse_url(&url_s)?;
        let body_sources = [json_s.is_some(), form_s.is_some(), graphql_query.is_some()]
            .iter().filter(|b| **b).count();
        if body_sources > 1 {
            return Err("--json-body, --form-body and --graphql-query are mutually exclusive".into());
        }
        if graphql_query.is_none() && (graphql_variables.is_some() || graphql_operation.is_some()) {
            return Err("--graphql-variables/--graphql-operation-name need --graphql-query".into());
        }
        if let Some(s) = json_s {
            let v: Value = serde_json::from_str(&s).map_err(|e| format!("invalid --json-body: {e}"))?;
            if !v.is_object() {
                return Err("--json-body must be a JSON object".into());
            }
            cfg.body = Some(if is_graphql_envelope(&v) { BodyKind::GraphQL(v) } else { BodyKind::Json(v) });
        }
        if let Some(s) = form_s {
            cfg.body = Some(BodyKind::Form(parse_form_body(&s)));
        }
        if let Some(query) = graphql_query {
            cfg.body = Some(BodyKind::GraphQL(build_graphql_envelope(
                &query,
                graphql_variables.as_deref(),
                graphql_operation.as_deref(),
            )?));
        }
        cfg.method = if cfg.body.is_some() { "POST".into() } else { "GET".into() };
    }
    merge_cookies(&mut cfg.headers, &cfg.cookies);
    match (&so_store_file, &so_trigger_file) {
        (Some(store_path), Some(trigger_path)) => {
            if so_poll == 0 || so_poll > 10 {
                return Err("--so-poll must be between 1 and 10".into());
            }
            if so_wait_ms > 60_000 {
                return Err("--so-wait-ms must be at most 60000".into());
            }
            let store_template = std::fs::read_to_string(store_path)
                .map_err(|e| format!("cannot read --so-store-file {store_path}: {e}"))?;
            let trigger_template = std::fs::read_to_string(trigger_path)
                .map_err(|e| format!("cannot read --so-trigger-file {trigger_path}: {e}"))?;
            validate_second_order_templates(&store_template, &trigger_template)?;
            // Validate both templates parse and collect hosts for the
            // authorization guard.
            let store_raw = parse_raw_request(
                &store_template.replace("{{payload}}", "shcanary"), scheme.as_deref())?;
            let trigger_raw = parse_raw_request(
                &trigger_template.replace("{{canary}}", "shcanary"), scheme.as_deref())?;
            if cfg.method == "second-order" {
                cfg.url = store_raw.url.clone();
            }
            let so_local = [&store_raw.url.host, &trigger_raw.url.host].iter()
                .all(|h| matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1"));
            if !so_local && !cfg.authorized {
                return Err("refusing non-localhost second-order target without --authorized".into());
            }
            cfg.second_order = Some(SecondOrder {
                store_template,
                trigger_template,
                scheme: scheme.clone(),
                wait_ms: so_wait_ms,
                poll: so_poll,
            });
        }
        (None, None) => {
            if (!cfg.trigger_headers.is_empty() || !cfg.trigger_cookies.is_empty())
                && !cfg.canary_graph
            {
                return Err("--so-trigger-header/--so-trigger-cookie need --so-store-file and --so-trigger-file, or --canary-graph".into());
            }
        }
        _ => return Err("--so-store-file and --so-trigger-file must be given together".into()),
    }
    if cfg.canary_graph {
        if request_file.is_some() || cfg.body.is_some() || cfg.second_order.is_some()
            || !cfg.orm_relations.is_empty() || !cfg.cross_canaries.is_empty() {
            return Err("--canary-graph takes only --url (plus session/crawl/output options); it cannot be combined with --request-file, a request body, ORM probes or second-order templates".into());
        }
        // The graph discovery is a same-origin crawl; classic parameter
        // probes are not run in this mode (they would store quote payloads
        // in the very fields whose trigger pages we then read).
        cfg.crawl = true;
    }
    if cfg.api_discovery {
        if cfg.canary_graph || request_file.is_some() || cfg.body.is_some()
            || cfg.second_order.is_some() || !cfg.orm_relations.is_empty()
            || !cfg.cross_canaries.is_empty() {
            return Err("--api-discovery takes only --url (plus session/crawl/probe/output options); it cannot be combined with --canary-graph, --request-file, a request body, ORM relations or second-order templates".into());
        }
        // API discovery starts from the crawled pages (script tags and
        // inline scripts), so it implies the same-origin crawl.
        cfg.crawl = true;
    }
    // Subcommand boundaries: each command owns one mode; legacy flag
    // mode keeps the historical combinations.
    match command {
        CommandKind::Scan => {
            if cfg.crawl || cfg.api_discovery || cfg.canary_graph
                || cfg.second_order.is_some()
            {
                return Err("scan takes one target; use 'sqlhound crawl', 'sqlhound discover', 'sqlhound canary' or 'sqlhound second-order' for those modes".into());
            }
        }
        CommandKind::Crawl => {
            if cfg.api_discovery || cfg.canary_graph || cfg.body.is_some()
                || request_file.is_some() || cfg.second_order.is_some()
            {
                return Err("crawl takes only a URL (plus session/crawl/probe/output options); use 'sqlhound discover' for API discovery or 'sqlhound canary' for the canary graph".into());
            }
        }
        CommandKind::Discover => {
            if cfg.canary_graph || cfg.body.is_some() || request_file.is_some()
                || cfg.second_order.is_some()
            {
                return Err("discover takes only a URL (plus session/crawl/probe/output options)".into());
            }
        }
        CommandKind::Canary => {
            if cfg.api_discovery || cfg.body.is_some() || request_file.is_some()
                || cfg.second_order.is_some()
            {
                return Err("canary takes only a URL (plus session/trigger/crawl/output options)".into());
            }
        }
        CommandKind::SecondOrder => {
            if cfg.second_order.is_none() {
                return Err("second-order needs --store <FILE> and --trigger <FILE> (see 'sqlhound help second-order')".into());
            }
            if had_url || cfg.body.is_some() || request_file.is_some()
                || cfg.crawl || cfg.api_discovery || cfg.canary_graph
            {
                return Err("second-order takes only --store/--trigger templates (plus trigger identity/output options)".into());
            }
        }
        CommandKind::Legacy => {}
    }
    validate_cross_canaries(&cfg.orm_relations, &cfg.cross_canaries)?;
    if cfg.cross_canaries.is_empty()
        && (!cfg.tenant_b_headers.is_empty() || !cfg.tenant_b_cookies.is_empty()) {
        return Err("--tenant-b-header/--tenant-b-cookie need --orm-cross-canary".into());
    }
    if cfg.repeats == 0 || cfg.repeats > 5 {
        return Err("--repeats must be between 1 and 5".into());
    }
    if target_params(&cfg).is_empty() && cfg.orm_relations.is_empty() && cfg.second_order.is_none() && !cfg.crawl && !cfg.canary_graph && !cfg.api_discovery {
        return Err("nothing to test: add a query/form parameter, a scalar JSON field, or --orm-relation".into());
    }
    let local = matches!(cfg.url.host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if !local && !cfg.authorized {
        return Err("refusing non-localhost target without --authorized (only scan systems you are authorized to test)".into());
    }
    Ok(cfg)
}

struct RawRequest {
    method: String,
    url: Url,
    headers: Vec<(String, String)>,
    body: Option<BodyKind>,
}

fn validate_second_order_templates(store: &str, trigger: &str) -> Result<(), String> {
    if !store.contains("{{payload}}") {
        return Err("--so-store-file template must contain {{payload}} where the stored value goes".into());
    }
    if !trigger.contains("{{canary}}") {
        return Err("--so-trigger-file template must contain {{canary}} to scope the trigger to the stored record".into());
    }
    Ok(())
}

/// String-context second-order variants. Each variant gets its own canary
/// so the trigger can be scoped to exactly one stored record; the marker
/// is the canary itself, echoed by the trigger response.
fn second_order_variants(base: &str) -> Vec<(&'static str, String, String)> {
    vec![
        ("benign", format!("{base}a"), format!("{base}a")),
        ("true", format!("{base}b"), format!("{base}b' AND '1'='1")),
        ("false", format!("{base}c"), format!("{base}c' AND '1'='2")),
        ("error", format!("{base}d"), format!("{base}d'")),
    ]
}

/// Parse a Burp-style raw HTTP request. Host, method, headers (including
/// Cookie/Authorization) and body are reused; hop-by-hop headers that the
/// HTTP client must own (Host, Content-Length, Connection,
/// Accept-Encoding, Content-Type) are dropped and regenerated.
fn parse_raw_request(text: &str, scheme: Option<&str>) -> Result<RawRequest, String> {
    let normalized = text.replace("\r\n", "\n");
    let (head, body_text) = match normalized.split_once("\n\n") {
        Some((h, b)) => (h, b.trim_end_matches(['\n', '\r'])),
        None => (normalized.trim_end(), ""),
    };
    let mut lines = head.lines();
    let request_line = lines.next().ok_or("empty request file")?.trim();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing method in request line")?.to_ascii_uppercase();
    if method.is_empty() || !method.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(format!("invalid method in request line: {request_line}"));
    }
    let target = parts.next().ok_or("missing target in request line")?;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut host: Option<String> = None;
    let mut content_type = String::new();
    for line in lines {
        if line.starts_with([' ', '\t']) {
            if let Some((_, v)) = headers.last_mut() {
                v.push(' ');
                v.push_str(line.trim());
            }
            continue;
        }
        let (k, v) = line.split_once(':')
            .ok_or_else(|| format!("invalid header line: {line}"))?;
        let (k, v) = (k.trim().to_string(), v.trim().to_string());
        match k.to_ascii_lowercase().as_str() {
            "host" => host = Some(v),
            "content-type" => content_type = v,
            "content-length" | "connection" | "accept-encoding" => {}
            _ => headers.push((k, v)),
        }
    }
    let url = if target.starts_with("http://") || target.starts_with("https://") {
        parse_url(target)?
    } else {
        if !target.starts_with('/') {
            return Err(format!("request target must be a path or absolute URL: {target}"));
        }
        let host = host.ok_or("raw request needs a Host header (or an absolute URL target)")?;
        let host_only = host.rsplit_once(':')
            .filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
            .map(|(h, _)| h)
            .unwrap_or(&host);
        let scheme = scheme.unwrap_or(
            if matches!(host_only, "127.0.0.1" | "localhost" | "::1") { "http" } else { "https" },
        );
        parse_url(&format!("{scheme}://{host}{target}"))?
    };
    let body = if body_text.trim().is_empty() {
        None
    } else if content_type.to_ascii_lowercase().contains("json") {
        match serde_json::from_str::<Value>(body_text) {
            Ok(v) if v.is_object() && is_graphql_envelope(&v) => Some(BodyKind::GraphQL(v)),
            Ok(v) if v.is_object() => Some(BodyKind::Json(v)),
            _ => Some(BodyKind::Raw(body_text.to_string(), content_type.clone())),
        }
    } else if content_type.to_ascii_lowercase().contains("application/x-www-form-urlencoded") {
        Some(BodyKind::Form(parse_form_body(body_text)))
    } else {
        let ct = if content_type.is_empty() { "text/plain".to_string() } else { content_type };
        Some(BodyKind::Raw(body_text.to_string(), ct))
    };
    Ok(RawRequest { method, url, headers, body })
}

/// Fold --cookie values into a single Cookie header, preserving any Cookie
/// header that came from a raw request or --header.
fn merge_cookies(headers: &mut Vec<(String, String)>, cookies: &[String]) {
    let mut values: Vec<String> = Vec::new();
    headers.retain(|(k, v)| {
        if k.eq_ignore_ascii_case("cookie") {
            values.push(v.clone());
            false
        } else {
            true
        }
    });
    values.extend(cookies.iter().cloned());
    if !values.is_empty() {
        headers.push(("Cookie".to_string(), values.join("; ")));
    }
}

fn parse_url(s: &str) -> Result<Url, String> {
    let (scheme, rest, default_port) = if let Some(r) = s.strip_prefix("https://") {
        ("https", r, 443)
    } else if let Some(r) = s.strip_prefix("http://") {
        ("http", r, 80)
    } else {
        return Err("URL must start with http:// or https://".into());
    };
    let (authority, path_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse::<u16>().map_err(|_| "invalid port")?)
        }
        _ => (authority.to_string(), default_port),
    };
    if host.is_empty() { return Err("empty host".into()); }
    let (path, query) = match path_query.split_once('?') {
        Some((p, q)) => (p.to_string(), q),
        None => (path_query.to_string(), ""),
    };
    let mut params = Vec::new();
    if !query.is_empty() {
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            params.push((url_decode(k), url_decode(v)));
        }
    }
    Ok(Url {
        scheme: scheme.to_string(),
        host,
        port,
        path: if path.is_empty() { "/".into() } else { path },
        params,
    })
}

fn scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn path_display(path: &[PathSeg]) -> String {
    let mut out = String::new();
    for seg in path {
        match seg {
            PathSeg::Key(k) => {
                if !out.is_empty() { out.push('.'); }
                out.push_str(k);
            }
            PathSeg::Index(i) => out.push_str(&format!("[{i}]")),
        }
    }
    out
}

fn leaf_name(path: &[PathSeg]) -> String {
    match path.last() {
        Some(PathSeg::Key(k)) => k.clone(),
        Some(PathSeg::Index(i)) => i.to_string(),
        None => String::new(),
    }
}

/// Recursively collect scalar leaves from nested objects/arrays.
/// Depth and count are capped so a huge body cannot explode the scan.
fn json_target_params(body: &Value) -> Vec<TargetParam> {
    fn walk(value: &Value, path: &mut Vec<PathSeg>, out: &mut Vec<TargetParam>) {
        if out.len() >= 50 || path.len() > 6 {
            return;
        }
        match value {
            Value::Object(obj) => {
                for (k, v) in obj {
                    path.push(PathSeg::Key(k.clone()));
                    walk(v, path, out);
                    path.pop();
                }
            }
            Value::Array(items) => {
                for (i, v) in items.iter().enumerate() {
                    path.push(PathSeg::Index(i));
                    walk(v, path, out);
                    path.pop();
                }
            }
            _ => {
                if let Some(scalar) = scalar_to_string(value) {
                    if !path.is_empty() {
                        out.push(TargetParam {
                            name: path_display(path),
                            leaf: leaf_name(path),
                            value: scalar,
                            location: Location::Json(path.clone()),
                        });
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(body, &mut Vec::new(), &mut out);
    out
}

fn parse_form_body(s: &str) -> Vec<(String, String)> {
    if s.is_empty() {
        return vec![];
    }
    s.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (url_decode(k), url_decode(v))
        })
        .collect()
}

fn build_form_body(params: &[(String, String)]) -> String {
    params.iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A GraphQL envelope has a query document string containing a selection
/// set, plus an optional variables object. Inline string arguments are
/// probed by replacing the literal in place (see graphql_inline_params).
fn is_graphql_envelope(body: &Value) -> bool {
    let Some(obj) = body.as_object() else { return false };
    let query_ok = obj.get("query")
        .and_then(|q| q.as_str())
        .map(|q| q.contains('{'))
        .unwrap_or(false);
    let variables_ok = obj.get("variables").map(|v| v.is_object()).unwrap_or(true);
    query_ok && variables_ok
}

fn build_graphql_envelope(
    query: &str,
    variables_s: Option<&str>,
    operation_name: Option<&str>,
) -> Result<Value, String> {
    if !query.contains('{') {
        return Err("--graphql-query must contain a selection set like { search { id } }".into());
    }
    let variables: Value = match variables_s {
        Some(s) => serde_json::from_str(s)
            .map_err(|e| format!("invalid --graphql-variables: {e}"))?,
        None => Value::Object(serde_json::Map::new()),
    };
    if !variables.is_object() {
        return Err("--graphql-variables must be a JSON object".into());
    }
    let mut envelope = serde_json::Map::new();
    envelope.insert("query".to_string(), Value::String(query.to_string()));
    envelope.insert("variables".to_string(), variables);
    if let Some(name) = operation_name {
        envelope.insert("operationName".to_string(), Value::String(name.to_string()));
    }
    Ok(Value::Object(envelope))
}

/// Decode a GraphQL string literal starting at `start` (a quote or a
/// block-string delimiter). Returns (decoded value, end byte index).
fn parse_graphql_string(query: &str, start: usize) -> Option<(String, usize)> {
    let bytes = query.as_bytes();
    if query[start..].starts_with("\"\"\"") {
        let content_start = start + 3;
        let end = query[content_start..].find("\"\"\"")? + content_start;
        return Some((query[content_start..end].trim().to_string(), end + 3));
    }
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                let esc = *bytes.get(i + 1)?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = query.get(i + 2..i + 6)?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        i += 4;
                    }
                    _ => return None,
                }
                i += 2;
            }
            _ => {
                let ch_len = query[i..].chars().next()?.len_utf8();
                out.push_str(&query[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    None
}

fn skip_graphql_space(query: &str, mut i: usize) -> usize {
    let bytes = query.as_bytes();
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b',') {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        return i;
    }
}

fn parse_graphql_name(query: &str, start: usize) -> Option<(String, usize)> {
    let bytes = query.as_bytes();
    if start >= bytes.len() || !(bytes[start].is_ascii_alphabetic() || bytes[start] == b'_') {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    Some((query[start..i].to_string(), i))
}

/// Skip a balanced (...) block starting at the opening parenthesis,
/// honoring string literals. Returns the index just past ')'.
fn skip_graphql_parens(query: &str, start: usize) -> usize {
    let bytes = query.as_bytes();
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                if let Some((_, end)) = parse_graphql_string(query, i) {
                    i = end;
                    continue;
                }
                return bytes.len();
            }
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    i
}

/// Parse one argument value, collecting inline string literals under
/// `path` (field.arg[.nested...]). Variables, numbers, booleans and
/// enums are skipped: only string arguments can carry a SQL payload
/// without breaking GraphQL typing. Returns the next index.
fn parse_graphql_value(
    query: &str,
    start: usize,
    path: &str,
    leaf: &str,
    out: &mut Vec<TargetParam>,
) -> usize {
    let i = skip_graphql_space(query, start);
    let bytes = query.as_bytes();
    if i >= bytes.len() || out.len() >= 50 {
        return i;
    }
    match bytes[i] {
        b'"' => match parse_graphql_string(query, i) {
            Some((value, end)) => {
                out.push(TargetParam {
                    name: path.to_string(),
                    leaf: leaf.to_string(),
                    value,
                    location: Location::GraphQLInline(i, end),
                });
                end
            }
            None => bytes.len(),
        },
        b'{' => {
            let mut j = i + 1;
            loop {
                j = skip_graphql_space(query, j);
                if j >= bytes.len() {
                    return j;
                }
                if bytes[j] == b'}' {
                    return j + 1;
                }
                let Some((key, after_key)) = parse_graphql_name(query, j) else {
                    return j + 1;
                };
                let colon = skip_graphql_space(query, after_key);
                if bytes.get(colon) != Some(&b':') {
                    return colon;
                }
                j = parse_graphql_value(
                    query,
                    colon + 1,
                    &format!("{path}.{key}"),
                    &key,
                    out,
                );
            }
        }
        b'[' => {
            let mut j = i + 1;
            let mut idx = 0usize;
            loop {
                j = skip_graphql_space(query, j);
                if j >= bytes.len() {
                    return j;
                }
                if bytes[j] == b']' {
                    return j + 1;
                }
                j = parse_graphql_value(
                    query,
                    j,
                    &format!("{path}[{idx}]"),
                    leaf,
                    out,
                );
                idx += 1;
            }
        }
        b'$' => {
            // Variable reference: probed through `variables`, not inline.
            match parse_graphql_name(query, i + 1) {
                Some((_, end)) => end,
                None => i + 1,
            }
        }
        _ => {
            // Number / boolean / enum / null literal: skip the token.
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric()
                    || matches!(bytes[j], b'_' | b'-' | b'+' | b'.'))
            {
                j += 1;
            }
            if j == i { i + 1 } else { j }
        }
    }
}

/// Inline string arguments in a GraphQL document, as target params whose
/// location is the literal's byte span. Operation variable definitions
/// and directive arguments are not field arguments and are skipped.
fn graphql_inline_params(query: &str) -> Vec<TargetParam> {
    let bytes = query.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 50 {
        match bytes[i] {
            b'"' => {
                i = parse_graphql_string(query, i).map(|(_, end)| end).unwrap_or(bytes.len());
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'@' => {
                // Directive: skip its name and argument block.
                let after = parse_graphql_name(query, i + 1)
                    .map(|(_, end)| end)
                    .unwrap_or(i + 1);
                let next = skip_graphql_space(query, after);
                i = if bytes.get(next) == Some(&b'(') {
                    skip_graphql_parens(query, next)
                } else {
                    after
                };
            }
            _ if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' => {
                let Some((name, after_name)) = parse_graphql_name(query, i) else {
                    i += 1;
                    continue;
                };
                if matches!(name.as_str(), "query" | "mutation" | "subscription") {
                    // Skip the operation name and variable definitions;
                    // default values there are not field arguments.
                    let mut next = skip_graphql_space(query, after_name);
                    if let Some((_, end)) = parse_graphql_name(query, next) {
                        next = skip_graphql_space(query, end);
                    }
                    i = if bytes.get(next) == Some(&b'(') {
                        skip_graphql_parens(query, next)
                    } else {
                        after_name
                    };
                    continue;
                }
                let next = skip_graphql_space(query, after_name);
                if bytes.get(next) != Some(&b'(') {
                    i = after_name;
                    continue;
                }
                // Field argument list: name: value pairs.
                let mut j = next + 1;
                loop {
                    j = skip_graphql_space(query, j);
                    if j >= bytes.len() {
                        break;
                    }
                    if bytes[j] == b')' {
                        j += 1;
                        break;
                    }
                    let Some((arg, after_arg)) = parse_graphql_name(query, j) else {
                        j += 1;
                        continue;
                    };
                    let colon = skip_graphql_space(query, after_arg);
                    if bytes.get(colon) != Some(&b':') {
                        j = colon;
                        continue;
                    }
                    j = parse_graphql_value(
                        query,
                        colon + 1,
                        &format!("{name}.{arg}"),
                        &arg,
                        &mut out,
                    );
                }
                i = j;
            }
            _ => i += 1,
        }
    }
    out
}

/// Replace an inline string literal in a GraphQL document with a probe
/// value, re-encoded as a JSON string literal (valid GraphQL syntax).
fn replace_graphql_inline(query: &str, start: usize, end: usize, value: &str) -> String {
    let encoded = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());
    format!("{}{}{}", &query[..start], encoded, &query[end..])
}

/// Scalar fields under `variables` (paths like variables.filter.q) plus
/// inline string arguments in the query document (search.q).
fn graphql_target_params(body: &Value) -> Vec<TargetParam> {
    let mut out: Vec<TargetParam> = json_target_params(body).into_iter()
        .filter(|p| matches!(&p.location, Location::Json(path)
            if matches!(path.first(), Some(PathSeg::Key(k)) if k == "variables")))
        .collect();
    if let Some(query) = body.get("query").and_then(|q| q.as_str()) {
        out.extend(graphql_inline_params(query));
    }
    out
}

fn target_params(cfg: &Config) -> Vec<TargetParam> {
    target_params_for(&cfg.url, &cfg.body)
}

fn target_params_for(url: &Url, body: &Option<BodyKind>) -> Vec<TargetParam> {
    let mut out: Vec<TargetParam> = url.params.iter().enumerate()
        .map(|(i, (name, value))| TargetParam {
            name: name.clone(),
            leaf: name.clone(),
            value: value.clone(),
            location: Location::Query(i),
        })
        .collect();
    match body {
        Some(BodyKind::Json(body)) => {
            if is_graphql_envelope(body) {
                out.extend(graphql_target_params(body));
            } else {
                out.extend(json_target_params(body));
            }
        }
        Some(BodyKind::GraphQL(body)) => out.extend(graphql_target_params(body)),
        Some(BodyKind::Form(params)) => {
            out.extend(params.iter().enumerate().map(|(i, (name, value))| TargetParam {
                name: name.clone(),
                leaf: name.clone(),
                value: value.clone(),
                location: Location::Form(i),
            }));
        }
        Some(BodyKind::Raw(_, _)) | None => {}
    }
    out
}

/// Serialize a JSON body, optionally overriding the value at a nested path
/// (string probe or ORM operator object), or inserting an extra key into a
/// parent object (duplicated key, or ORM lookup sibling like `q__exact`).
fn build_json_body(
    body: &Value,
    override_path: Option<(&[PathSeg], &Value)>,
    insert: Option<(&[PathSeg], &str, &Value)>,
) -> String {
    fn write(
        value: &Value,
        path: &mut Vec<PathSeg>,
        override_path: Option<(&[PathSeg], &Value)>,
        insert: Option<(&[PathSeg], &str, &Value)>,
        out: &mut String,
    ) {
        if let Some((target, probe)) = override_path {
            if path.as_slice() == target {
                out.push_str(&probe.to_string());
                return;
            }
        }
        match value {
            Value::Object(obj) => {
                out.push('{');
                let mut first = true;
                for (k, v) in obj {
                    if !first { out.push(','); }
                    first = false;
                    out.push_str(&serde_json::to_string(k).unwrap());
                    out.push(':');
                    path.push(PathSeg::Key(k.clone()));
                    write(v, path, override_path, insert, out);
                    path.pop();
                }
                // Insert an extra key into this object when it is the parent.
                if let Some((parent, key, inserted)) = insert {
                    if parent == path.as_slice() {
                        if !first { out.push(','); }
                        out.push_str(&serde_json::to_string(key).unwrap());
                        out.push(':');
                        out.push_str(&inserted.to_string());
                    }
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    path.push(PathSeg::Index(i));
                    write(v, path, override_path, insert, out);
                    path.pop();
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut out = String::new();
    write(body, &mut Vec::new(), override_path, insert, &mut out);
    out
}

/// A structured probe payload for ORM operator/lookup detection.
#[derive(Debug, Clone)]
enum ProbePayload {
    /// Replace a JSON scalar with an operator object, e.g. {"$eq": "books"}.
    JsonValue(Value),
    /// Insert a sibling key next to a JSON field, e.g. "q__exact": "books".
    JsonSibling(String, Value),
    /// Replace a query/form key, e.g. q[$eq]=books or q__exact=books.
    ReplaceKey(String, String),
}

struct OrmPair {
    label: &'static str,
    true_payload: ProbePayload,
    false_payload: ProbePayload,
}

fn operator_object(op: &str, value: &str) -> Value {
    let mut map = serde_json::Map::new();
    map.insert(op.to_string(), Value::String(value.to_string()));
    Value::Object(map)
}

/// ORM leak probe pairs. Each pair is an oracle: the true payload should
/// reproduce the baseline, the false payload should diverge — but only if
/// the backend actually interprets the operator/lookup. A backend that
/// rejects structured values rejects both sides, so no pair validates.
fn orm_probe_pairs(param: &TargetParam) -> Vec<OrmPair> {
    const NOMATCH: &str = "__sqlhound_nomatch__";
    let v = param.value.as_str();
    let prefix: String = v.chars().take(3).collect();
    let prefix = if prefix.is_empty() { v } else { prefix.as_str() };
    let leaf = param.leaf.as_str();
    let mut pairs = Vec::new();
    match &param.location {
        Location::Json(path) => {
            pairs.push(OrmPair {
                label: "orm/operator-$eq",
                true_payload: ProbePayload::JsonValue(operator_object("$eq", v)),
                false_payload: ProbePayload::JsonValue(operator_object("$eq", NOMATCH)),
            });
            pairs.push(OrmPair {
                label: "orm/operator-$ne",
                true_payload: ProbePayload::JsonValue(operator_object("$ne", NOMATCH)),
                false_payload: ProbePayload::JsonValue(operator_object("$ne", v)),
            });
            pairs.push(OrmPair {
                label: "orm/operator-equals",
                true_payload: ProbePayload::JsonValue(operator_object("equals", v)),
                false_payload: ProbePayload::JsonValue(operator_object("equals", NOMATCH)),
            });
            pairs.push(OrmPair {
                label: "orm/operator-contains",
                true_payload: ProbePayload::JsonValue(operator_object("contains", prefix)),
                false_payload: ProbePayload::JsonValue(operator_object("contains", NOMATCH)),
            });
            // Lookup siblings only make sense next to a named field.
            if matches!(path.last(), Some(PathSeg::Key(_))) {
                pairs.push(OrmPair {
                    label: "orm/lookup-__exact",
                    true_payload: ProbePayload::JsonSibling(
                        format!("{leaf}__exact"), Value::String(v.to_string())),
                    false_payload: ProbePayload::JsonSibling(
                        format!("{leaf}__exact"), Value::String(NOMATCH.to_string())),
                });
                pairs.push(OrmPair {
                    label: "orm/lookup-__contains",
                    true_payload: ProbePayload::JsonSibling(
                        format!("{leaf}__contains"), Value::String(prefix.to_string())),
                    false_payload: ProbePayload::JsonSibling(
                        format!("{leaf}__contains"), Value::String(NOMATCH.to_string())),
                });
            }
        }
        Location::GraphQLInline(_, _) => {
            // A typed GraphQL argument cannot become an operator object
            // without changing the document shape; no ORM pairs here.
        }
        Location::Query(_) | Location::Form(_) => {
            let key = param.name.as_str();
            pairs.push(OrmPair {
                label: "orm/operator-$eq",
                true_payload: ProbePayload::ReplaceKey(format!("{key}[$eq]"), v.to_string()),
                false_payload: ProbePayload::ReplaceKey(format!("{key}[$eq]"), NOMATCH.to_string()),
            });
            pairs.push(OrmPair {
                label: "orm/operator-$ne",
                true_payload: ProbePayload::ReplaceKey(format!("{key}[$ne]"), NOMATCH.to_string()),
                false_payload: ProbePayload::ReplaceKey(format!("{key}[$ne]"), v.to_string()),
            });
            pairs.push(OrmPair {
                label: "orm/lookup-__exact",
                true_payload: ProbePayload::ReplaceKey(format!("{key}__exact"), v.to_string()),
                false_payload: ProbePayload::ReplaceKey(format!("{key}__exact"), NOMATCH.to_string()),
            });
            pairs.push(OrmPair {
                label: "orm/lookup-__contains",
                true_payload: ProbePayload::ReplaceKey(format!("{key}__contains"), prefix.to_string()),
                false_payload: ProbePayload::ReplaceKey(format!("{key}__contains"), NOMATCH.to_string()),
            });
        }
    }
    pairs
}

/// A relational ORM target supplied by the operator: a relation path and a
/// known canary value from their own test account. The scanner never guesses
/// relation names or values; it only checks whether filtering through the
/// relation is interpreted at all.
#[derive(Debug, Clone)]
struct RelationSpec {
    path: Vec<String>,
    value: String,
}

impl RelationSpec {
    fn display(&self) -> String {
        self.path.join(".")
    }
}

fn parse_relation_spec(s: &str) -> Result<RelationSpec, String> {
    let (path_s, value) = s.split_once('=')
        .ok_or("--orm-relation must look like customer.email=alice@example.test")?;
    let path: Vec<String> = path_s.split('.').filter(|p| !p.is_empty()).map(|p| p.to_string()).collect();
    if path.len() < 2 {
        return Err("--orm-relation path needs at least relation.field".into());
    }
    if value.is_empty() {
        return Err("--orm-relation value must be a known canary value".into());
    }
    Ok(RelationSpec { path, value: value.to_string() })
}

/// A cross-tenant canary must target a relation already declared with
/// --orm-relation (own canary), with a different value.
fn validate_cross_canaries(
    relations: &[RelationSpec],
    cross_canaries: &[RelationSpec],
) -> Result<(), String> {
    for cross in cross_canaries {
        match relations.iter().find(|r| r.path == cross.path) {
            None => return Err(format!(
                "--orm-cross-canary {} needs a matching --orm-relation with your own canary",
                cross.display()
            )),
            Some(own) if own.value == cross.value => return Err(format!(
                "--orm-cross-canary {} must differ from your own canary",
                cross.display()
            )),
            _ => {}
        }
    }
    Ok(())
}

/// Alternate identity: base headers minus Cookie/Authorization (the base
/// identity's credentials), plus operator-supplied headers/cookies.
/// None when no alternate identity was supplied.
fn alternate_identity_headers(
    cfg: &Config,
    extra_headers: &[(String, String)],
    extra_cookies: &[String],
) -> Option<Vec<(String, String)>> {
    if extra_headers.is_empty() && extra_cookies.is_empty() {
        return None;
    }
    let mut headers: Vec<(String, String)> = cfg.headers.iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("cookie") && !k.eq_ignore_ascii_case("authorization"))
        .cloned()
        .collect();
    headers.extend(extra_headers.iter().cloned());
    merge_cookies(&mut headers, extra_cookies);
    Some(headers)
}

fn tenant_b_identity_headers(cfg: &Config) -> Option<Vec<(String, String)>> {
    alternate_identity_headers(cfg, &cfg.tenant_b_headers, &cfg.tenant_b_cookies)
}

/// Trigger identity (e.g. admin) for second-order templates and the
/// canary graph. Base credentials are stripped, never mixed in.
fn trigger_identity_headers(cfg: &Config) -> Option<Vec<(String, String)>> {
    alternate_identity_headers(cfg, &cfg.trigger_headers, &cfg.trigger_cookies)
}

#[derive(Debug, Clone)]
enum RelationPayload {
    /// Extra query/form key, e.g. customer__email__exact=alice@example.test
    ExtraKey(String, String),
    /// JSON fragment deep-merged at the relation root,
    /// e.g. {"customer":{"email":{"equals":"alice@example.test"}}}
    JsonFragment(Value),
    /// Single JSON key inserted at the relation root,
    /// e.g. "customer__email__exact": "alice@example.test"
    JsonKey(String, Value),
}

struct RelationPair {
    label: &'static str,
    true_payload: RelationPayload,
    false_payload: RelationPayload,
}

fn relation_fragment(path: &[String], leaf: Value) -> Value {
    let mut current = leaf;
    for seg in path.iter().rev() {
        let mut map = serde_json::Map::new();
        map.insert(seg.clone(), current);
        current = Value::Object(map);
    }
    current
}

fn relation_probe_pairs(spec: &RelationSpec, is_json: bool) -> Vec<RelationPair> {
    const NOMATCH: &str = "__sqlhound_nomatch__";
    let v = spec.value.as_str();
    let prefix: String = v.chars().take(3).collect();
    let prefix = if prefix.is_empty() { v } else { prefix.as_str() };
    let django = spec.path.join("__");
    let mut pairs = Vec::new();
    if is_json {
        pairs.push(RelationPair {
            label: "orm-relation/nested-equals",
            true_payload: RelationPayload::JsonFragment(
                relation_fragment(&spec.path, operator_object("equals", v))),
            false_payload: RelationPayload::JsonFragment(
                relation_fragment(&spec.path, operator_object("equals", NOMATCH))),
        });
        pairs.push(RelationPair {
            label: "orm-relation/nested-$eq",
            true_payload: RelationPayload::JsonFragment(
                relation_fragment(&spec.path, operator_object("$eq", v))),
            false_payload: RelationPayload::JsonFragment(
                relation_fragment(&spec.path, operator_object("$eq", NOMATCH))),
        });
        pairs.push(RelationPair {
            label: "orm-relation/nested-contains",
            true_payload: RelationPayload::JsonFragment(
                relation_fragment(&spec.path, operator_object("contains", prefix))),
            false_payload: RelationPayload::JsonFragment(
                relation_fragment(&spec.path, operator_object("contains", NOMATCH))),
        });
        pairs.push(RelationPair {
            label: "orm-relation/lookup-__exact",
            true_payload: RelationPayload::JsonKey(
                format!("{django}__exact"), Value::String(v.to_string())),
            false_payload: RelationPayload::JsonKey(
                format!("{django}__exact"), Value::String(NOMATCH.to_string())),
        });
        pairs.push(RelationPair {
            label: "orm-relation/lookup-__contains",
            true_payload: RelationPayload::JsonKey(
                format!("{django}__contains"), Value::String(prefix.to_string())),
            false_payload: RelationPayload::JsonKey(
                format!("{django}__contains"), Value::String(NOMATCH.to_string())),
        });
    } else {
        let bracket = {
            let mut key = spec.path[0].clone();
            for seg in &spec.path[1..] {
                key.push_str(&format!("[{seg}]"));
            }
            key
        };
        pairs.push(RelationPair {
            label: "orm-relation/lookup-__exact",
            true_payload: RelationPayload::ExtraKey(format!("{django}__exact"), v.to_string()),
            false_payload: RelationPayload::ExtraKey(format!("{django}__exact"), NOMATCH.to_string()),
        });
        pairs.push(RelationPair {
            label: "orm-relation/lookup-__contains",
            true_payload: RelationPayload::ExtraKey(format!("{django}__contains"), prefix.to_string()),
            false_payload: RelationPayload::ExtraKey(format!("{django}__contains"), NOMATCH.to_string()),
        });
        pairs.push(RelationPair {
            label: "orm-relation/bracket-$eq",
            true_payload: RelationPayload::ExtraKey(format!("{bracket}[$eq]"), v.to_string()),
            false_payload: RelationPayload::ExtraKey(format!("{bracket}[$eq]"), NOMATCH.to_string()),
        });
        pairs.push(RelationPair {
            label: "orm-relation/bracket-$ne",
            true_payload: RelationPayload::ExtraKey(format!("{bracket}[$ne]"), NOMATCH.to_string()),
            false_payload: RelationPayload::ExtraKey(format!("{bracket}[$ne]"), v.to_string()),
        });
    }
    pairs
}

fn deep_merge(base: &mut Value, fragment: Value) {
    match (base, fragment) {
        (Value::Object(base_map), Value::Object(frag_map)) => {
            for (k, v) in frag_map {
                match base_map.get_mut(&k) {
                    Some(existing) => deep_merge(existing, v),
                    None => { base_map.insert(k, v); }
                }
            }
        }
        (base, fragment) => *base = fragment,
    }
}

/// Navigate to (creating if needed) the object at a dotted root path.
fn json_root_mut<'a>(body: &'a mut Value, root: &[String]) -> &'a mut Value {
    let mut current = body;
    for seg in root {
        if !current.is_object() {
            *current = Value::Object(serde_json::Map::new());
        }
        current = current.as_object_mut().unwrap()
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
    }
    if !current.is_object() {
        *current = Value::Object(serde_json::Map::new());
    }
    current
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => { out.push(b' '); i += 1; }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => { out.push(b); i += 3; }
                    Err(_) => { out.push(bytes[i]); i += 1; }
                }
            }
            b => { out.push(b); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn cluster_token(token: &str) -> String {
    let has_digit = token.chars().any(|c| c.is_ascii_digit());
    let has_alpha = token.chars().any(|c| c.is_ascii_alphabetic());
    if has_digit && !has_alpha {
        return "#".to_string();
    }
    if token.len() >= 16 && has_digit && has_alpha
        && token.chars().all(|c| c.is_ascii_hexdigit()) {
        return "#hex".to_string();
    }
    if token.len() >= 20 && has_digit && has_alpha {
        return "#id".to_string();
    }
    token.to_string()
}

fn fingerprint(r: &Response) -> Fingerprint {
    let tokens: Vec<String> = r.body.to_ascii_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect();
    let cluster_tokens = tokens.iter().map(|t| cluster_token(t)).collect();
    Fingerprint {
        status: r.status,
        len: r.body.len(),
        tokens,
        cluster_tokens,
        elapsed_ms: r.elapsed_ms,
    }
}

fn similarity_tokens(a_status: u16, a: &[String], b_status: u16, b: &[String]) -> f64 {
    if a_status != b_status {
        return 0.0;
    }
    let sa: HashSet<&String> = a.iter().collect();
    let sb: HashSet<&String> = b.iter().collect();
    let union = sa.union(&sb).count();
    let jaccard = if union == 0 { 1.0 } else { sa.intersection(&sb).count() as f64 / union as f64 };
    let max_len = a.len().max(b.len());
    let positional = if max_len == 0 {
        1.0
    } else {
        let same = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
        same as f64 / max_len as f64
    };
    0.3 * jaccard + 0.7 * positional * positional
}

/// 0.0..=1.0. Mixes set similarity with order-sensitive similarity so that
/// an ORDER BY oracle (same rows, different order) is visible.
fn similarity(a: &Fingerprint, b: &Fingerprint) -> f64 {
    similarity_tokens(a.status, &a.tokens, b.status, &b.tokens)
}

/// Cluster similarity on volatile-masked tokens: is this the same page
/// shape, ignoring timestamps, counters and request ids?
fn similarity_cluster(a: &Fingerprint, b: &Fingerprint) -> f64 {
    similarity_tokens(a.status, &a.cluster_tokens, b.status, &b.cluster_tokens)
}

/// Similarity to the nearest baseline cluster representative (raw tokens).
/// Rotating/A-B baseline content forms several clusters; a true payload
/// must match one of them, a false payload must diverge from all.
fn nearest_baseline_sim(baselines: &[Fingerprint], fp: &Fingerprint) -> f64 {
    baselines.iter().map(|b| similarity(b, fp)).fold(0.0_f64, f64::max)
}

fn nearest_baseline_cluster_sim(baselines: &[Fingerprint], fp: &Fingerprint) -> f64 {
    baselines.iter().map(|b| similarity_cluster(b, fp)).fold(0.0_f64, f64::max)
}

/// Oracle similarity: raw tokens normally (order oracle needs real ids);
/// cluster tokens only when the raw baseline is volatile-unstable.
fn oracle_sim(baselines: &[Fingerprint], fp: &Fingerprint, use_cluster: bool) -> f64 {
    if use_cluster {
        nearest_baseline_cluster_sim(baselines, fp)
    } else {
        nearest_baseline_sim(baselines, fp)
    }
}

/// (raw min sim, cluster min sim) of baselines against the first baseline.
fn baseline_stability(baselines: &[Fingerprint]) -> (f64, f64) {
    if baselines.len() < 2 {
        return (1.0, 1.0);
    }
    let raw = baselines[1..].iter()
        .map(|fp| similarity(&baselines[0], fp))
        .fold(1.0_f64, f64::min);
    let cluster = baselines[1..].iter()
        .map(|fp| similarity_cluster(&baselines[0], fp))
        .fold(1.0_f64, f64::min);
    (raw, cluster)
}

fn median(mut values: Vec<u128>) -> u128 {
    values.sort_unstable();
    if values.is_empty() { 0 } else { values[values.len() / 2] }
}

struct TimingStats {
    median: u128,
    mad: u128,
    min: u128,
    max: u128,
    n: usize,
}

fn timing_stats(samples: &[u128]) -> TimingStats {
    let med = median(samples.to_vec());
    let deviations: Vec<u128> = samples.iter().map(|s| s.abs_diff(med)).collect();
    TimingStats {
        median: med,
        mad: median(deviations),
        min: samples.iter().min().copied().unwrap_or(0),
        max: samples.iter().max().copied().unwrap_or(0),
        n: samples.len(),
    }
}

/// Robust timing verdict: median delta at least 1s, full separation
/// (slowest control still 500ms below fastest slow sample), and a robust
/// z-score (delta over pooled MAD scale) of at least 4.
fn timing_verdict(slow: &[u128], fast: &[u128]) -> (bool, i128, f64) {
    let s = timing_stats(slow);
    let f = timing_stats(fast);
    let delta = s.median as i128 - f.median as i128;
    let scale = 1.4826 * (s.mad.max(f.mad) as f64) + 50.0;
    let z = delta as f64 / scale;
    let confirmed = delta >= 1000 && s.min > f.max + 500 && z >= 4.0;
    (confirmed, delta, z)
}

fn sql_error(body: &str) -> Option<&'static str> {
    let b = body.to_ascii_lowercase();
    const SIGS: &[&str] = &[
        "sql syntax", "syntax error", "unknown column", "no such column",
        "ora-", "postgresql", "mysql", "sqlite", "odbc", "unterminated quoted",
    ];
    SIGS.iter().find(|s| b.contains(**s)).copied()
}

fn is_identifier_param(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["sort", "order", "group", "column", "field", "metric", "dimension", "ordering"]
        .iter().any(|k| n.contains(k))
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum SqlContext {
    Str,
    Numeric,
    Identifier,
}

impl SqlContext {
    fn label(&self) -> &'static str {
        match self {
            SqlContext::Str => "string",
            SqlContext::Numeric => "numeric",
            SqlContext::Identifier => "identifier",
        }
    }
}

/// Infer the likely SQL context from the parameter name, its baseline
/// value, and whether a quote probe produced a SQL error. The adaptive
/// oracle probes the inferred context first and skips the others once
/// a reproducible oracle is confirmed.
fn infer_context(name: &str, value: &str, quote_error: bool) -> (SqlContext, f64, &'static str) {
    if is_identifier_param(name) {
        return (SqlContext::Identifier, 0.85, "identifier-like parameter name");
    }
    if value.trim().parse::<f64>().is_ok() {
        return (SqlContext::Numeric, 0.80, "numeric baseline value");
    }
    if quote_error {
        return (SqlContext::Str, 0.90, "quote probe produced SQL error");
    }
    (SqlContext::Str, 0.60, "default string context")
}

/// Confidence in a confirmed oracle from separation margin and rounds.
fn oracle_confidence(t_min: f64, f_max: f64, rounds: usize) -> f64 {
    let margin = (t_min - f_max).clamp(0.0, 1.0);
    (0.55 + 0.35 * margin + 0.05 * (rounds.saturating_sub(1) as f64)).min(0.99)
}

fn oracle_confirmed(t_min: f64, f_max: f64) -> bool {
    (t_min >= 0.85 && f_max <= 0.70) || (t_min >= 0.95 && f_max < t_min - 0.08)
}

struct Scanner<'a> {
    cfg: &'a Config,
    client: reqwest::blocking::Client,
    requests: usize,
    cur_url: Url,
    cur_method: String,
    cur_body: Option<BodyKind>,
}

impl<'a> Scanner<'a> {
    fn new(cfg: &'a Config) -> Result<Self, String> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .danger_accept_invalid_certs(cfg.insecure)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("sqlhound/1.7")
            .build()
            .map_err(|e| format!("HTTP client init failed: {e}"))?;
        Ok(Self {
            cur_url: cfg.url.clone(),
            cur_method: cfg.method.clone(),
            cur_body: cfg.body.clone(),
            cfg,
            client,
            requests: 0,
        })
    }

    fn set_target(&mut self, url: Url, method: String, body: Option<BodyKind>) {
        self.cur_url = url;
        self.cur_method = method;
        self.cur_body = body;
    }

    fn fetch_page(&mut self, url: &Url) -> Result<String, String> {
        self.fetch_page_with_headers(url, None)
    }

    fn fetch_page_with_headers(
        &mut self,
        url: &Url,
        headers: Option<&[(String, String)]>,
    ) -> Result<String, String> {
        let (resp, _) = self.fetch_parts_m(url_to_string(url), None, headers, "GET")?;
        Ok(resp.body)
    }

    /// Build (url, body, content-type) for baseline, a value override,
    /// or a duplicate probe.
    fn request_parts(
        &self,
        override_param: Option<(&TargetParam, &str)>,
        duplicate_param: Option<&TargetParam>,
        probe_param: Option<(&TargetParam, &ProbePayload)>,
    ) -> (String, Option<(String, String)>) {
        let mut query = self.cur_url.params.clone();
        if let Some((param, value)) = override_param {
            if let Location::Query(idx) = param.location {
                query[idx].1 = value.to_string();
            }
        }
        if let Some(param) = duplicate_param {
            if let Location::Query(_) = param.location {
                query.push((param.leaf.clone(), "__sqlhound_dup__".to_string()));
            }
        }
        if let Some((param, ProbePayload::ReplaceKey(key, value))) = probe_param {
            if let Location::Query(idx) = param.location {
                query[idx] = (key.clone(), value.clone());
            }
        }
        let mut url = format!(
            "{}://{}:{}{}",
            self.cur_url.scheme, self.cur_url.host, self.cur_url.port, self.cur_url.path
        );
        if !query.is_empty() {
            url.push('?');
            url.push_str(&build_form_body(&query));
        }
        let body = match &self.cur_body {
            Some(BodyKind::GraphQL(envelope))
                if matches!(override_param, Some((param, _))
                    if matches!(param.location, Location::GraphQLInline(_, _))) =>
            {
                let (param, value) = override_param.unwrap();
                let Location::GraphQLInline(start, end) = param.location else {
                    unreachable!()
                };
                let mut mutated = envelope.clone();
                if let Some(query) = envelope.get("query").and_then(|q| q.as_str()) {
                    mutated["query"] = Value::String(replace_graphql_inline(
                        query, start, end, value,
                    ));
                }
                Some((mutated.to_string(), "application/json".to_string()))
            }
            Some(BodyKind::Json(json)) | Some(BodyKind::GraphQL(json)) => {
                // Owned probe values so references below stay valid.
                let override_value: Option<Value> = match (override_param, probe_param) {
                    (Some((param, value)), _) if matches!(param.location, Location::Json(_)) => {
                        Some(Value::String(value.to_string()))
                    }
                    (_, Some((_, ProbePayload::JsonValue(v)))) => Some(v.clone()),
                    _ => None,
                };
                let ov = match (override_param, probe_param, &override_value) {
                    (Some((param, _)), _, Some(v)) => match &param.location {
                        Location::Json(path) => Some((path.as_slice(), v)),
                        _ => None,
                    },
                    (_, Some((param, ProbePayload::JsonValue(_))), Some(v)) => match &param.location {
                        Location::Json(path) => Some((path.as_slice(), v)),
                        _ => None,
                    },
                    _ => None,
                };
                let dup_value = Value::String("__sqlhound_dup__".to_string());
                let insert = match (duplicate_param, probe_param) {
                    (Some(param), _) => match &param.location {
                        Location::Json(path) if !path.is_empty() => {
                            Some((&path[..path.len() - 1], param.leaf.as_str(), &dup_value))
                        }
                        _ => None,
                    },
                    (_, Some((param, ProbePayload::JsonSibling(key, value)))) => {
                        match &param.location {
                            Location::Json(path) if !path.is_empty() => {
                                Some((&path[..path.len() - 1], key.as_str(), value))
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                };
                Some((build_json_body(json, ov, insert), "application/json".to_string()))
            }
            Some(BodyKind::Form(params)) => {
                let mut form = params.clone();
                if let Some((param, value)) = override_param {
                    if let Location::Form(idx) = param.location {
                        form[idx].1 = value.to_string();
                    }
                }
                if let Some(param) = duplicate_param {
                    if let Location::Form(_) = param.location {
                        form.push((param.leaf.clone(), "__sqlhound_dup__".to_string()));
                    }
                }
                if let Some((param, ProbePayload::ReplaceKey(key, value))) = probe_param {
                    if let Location::Form(idx) = param.location {
                        form[idx] = (key.clone(), value.clone());
                    }
                }
                Some((build_form_body(&form), "application/x-www-form-urlencoded".to_string()))
            }
            Some(BodyKind::Raw(raw, content_type)) => Some((raw.clone(), content_type.clone())),
            None => None,
        };
        (url, body)
    }

    fn fetch_parts(&mut self, url: String, body: Option<(String, String)>) -> Result<(Response, Fingerprint), String> {
        self.fetch_parts_h(url, body, None)
    }

    fn fetch_parts_h(
        &mut self,
        url: String,
        body: Option<(String, String)>,
        headers: Option<&[(String, String)]>,
    ) -> Result<(Response, Fingerprint), String> {
        let method = self.cur_method.clone();
        self.fetch_parts_m(url, body, headers, &method)
    }

    fn fetch_parts_m(
        &mut self,
        url: String,
        body: Option<(String, String)>,
        headers: Option<&[(String, String)]>,
        method_str: &str,
    ) -> Result<(Response, Fingerprint), String> {
        let cap = if self.cfg.crawl || self.cfg.canary_graph { 3000 } else { 300 };
        if self.requests >= cap {
            return Err(format!("request cap reached ({cap})"));
        }
        if self.requests > 0 && self.cfg.delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.cfg.delay_ms));
        }
        self.requests += 1;
        let start = Instant::now();
        let method = match method_str {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            "PUT" => reqwest::Method::PUT,
            "PATCH" => reqwest::Method::PATCH,
            "DELETE" => reqwest::Method::DELETE,
            "HEAD" => reqwest::Method::HEAD,
            _ if body.is_some() => reqwest::Method::POST,
            _ => reqwest::Method::GET,
        };
        let mut req = self.client.request(method, &url).header("Accept", "*/*");
        for (k, v) in headers.unwrap_or(&self.cfg.headers) {
            req = req.header(k, v);
        }
        if let Some((b, content_type)) = body {
            req = req.header("Content-Type", content_type).body(b);
        }
        let resp = req.send().map_err(|e| format!("request to {url} failed: {e}"))?;
        let status = resp.status().as_u16();
        let text = resp.text().unwrap_or_default();
        let r = Response { status, body: text, elapsed_ms: start.elapsed().as_millis() };
        let fp = fingerprint(&r);
        Ok((r, fp))
    }

    fn fetch_baseline(&mut self) -> Result<(Response, Fingerprint), String> {
        let (url, body) = self.request_parts(None, None, None);
        self.fetch_parts(url, body)
    }

    fn fetch_baseline_h(
        &mut self,
        headers: Option<&[(String, String)]>,
    ) -> Result<(Response, Fingerprint), String> {
        let (url, body) = self.request_parts(None, None, None);
        self.fetch_parts_h(url, body, headers)
    }

    fn fetch_value(&mut self, param: &TargetParam, value: &str) -> Result<(Response, Fingerprint), String> {
        let (url, body) = self.request_parts(Some((param, value)), None, None);
        self.fetch_parts(url, body)
    }

    fn fetch_duplicate(&mut self, param: &TargetParam) -> Result<(Response, Fingerprint), String> {
        let (url, body) = self.request_parts(None, Some(param), None);
        self.fetch_parts(url, body)
    }

    fn fetch_probe(&mut self, param: &TargetParam, payload: &ProbePayload) -> Result<(Response, Fingerprint), String> {
        let (url, body) = self.request_parts(None, None, Some((param, payload)));
        self.fetch_parts(url, body)
    }

    fn oracle_evidence(&self, label: &str, baseline: &Fingerprint, true_sims: &[f64], false_sims: &[f64]) -> Option<String> {
        let t_min = true_sims.iter().cloned().fold(1.0_f64, f64::min);
        let f_max = false_sims.iter().cloned().fold(0.0_f64, f64::max);
        let _ = baseline;
        // Strong divergence, or a smaller but consistent order-only gap
        // (same rows, different order) with true matching baseline closely.
        if oracle_confirmed(t_min, f_max) {
            Some(format!(
                "{label}: true~baseline (min sim {t_min:.2}), false diverges (max sim {f_max:.2}), {} A/B repetitions",
                self.cfg.repeats
            ))
        } else {
            None
        }
    }

    /// Validate an ORM operator/lookup pair with A/B/A/B repetition.
    fn boolean_pair_probe(
        &mut self,
        param: &TargetParam,
        baselines: &[Fingerprint],
        pair: &OrmPair,
        use_cluster: bool,
    ) -> Result<Option<String>, String> {
        let mut true_sims = Vec::new();
        let mut false_sims = Vec::new();
        for _ in 0..self.cfg.repeats {
            let (_, t) = self.fetch_probe(param, &pair.true_payload)?;
            let (_, f) = self.fetch_probe(param, &pair.false_payload)?;
            true_sims.push(oracle_sim(baselines, &t, use_cluster));
            false_sims.push(oracle_sim(baselines, &f, use_cluster));
        }
        Ok(self.oracle_evidence(pair.label, &baselines[0], &true_sims, &false_sims))
    }

    fn fetch_relation(&mut self, payload: &RelationPayload) -> Result<(Response, Fingerprint), String> {
        self.fetch_relation_h(payload, None)
    }

    fn fetch_relation_h(
        &mut self,
        payload: &RelationPayload,
        headers: Option<&[(String, String)]>,
    ) -> Result<(Response, Fingerprint), String> {
        let mut query = self.cur_url.params.clone();
        // GraphQL relation filters belong inside variables by default.
        let relation_root: Vec<String> =
            if matches!(self.cur_body, Some(BodyKind::GraphQL(_))) && self.cfg.orm_relation_root.is_empty() {
                vec!["variables".to_string()]
            } else {
                self.cfg.orm_relation_root.clone()
            };
        let body: Option<(String, String)> = match &self.cur_body {
            Some(BodyKind::Json(json)) | Some(BodyKind::GraphQL(json)) => {
                let mut merged = json.clone();
                match payload {
                    RelationPayload::JsonFragment(fragment) => {
                        let root = json_root_mut(&mut merged, &relation_root);
                        deep_merge(root, fragment.clone());
                    }
                    RelationPayload::JsonKey(key, value) => {
                        let root = json_root_mut(&mut merged, &relation_root);
                        root.as_object_mut().unwrap().insert(key.clone(), value.clone());
                    }
                    RelationPayload::ExtraKey(key, value) => {
                        query.push((key.clone(), value.clone()));
                    }
                }
                Some((merged.to_string(), "application/json".to_string()))
            }
            Some(BodyKind::Form(params)) => {
                let mut form = params.clone();
                if let RelationPayload::ExtraKey(key, value) = payload {
                    form.push((key.clone(), value.clone()));
                }
                Some((build_form_body(&form), "application/x-www-form-urlencoded".to_string()))
            }
            Some(BodyKind::Raw(raw, content_type)) => {
                if let RelationPayload::ExtraKey(key, value) = payload {
                    query.push((key.clone(), value.clone()));
                }
                Some((raw.clone(), content_type.clone()))
            }
            None => {
                if let RelationPayload::ExtraKey(key, value) = payload {
                    query.push((key.clone(), value.clone()));
                }
                None
            }
        };
        let mut url = format!(
            "{}://{}:{}{}",
            self.cur_url.scheme, self.cur_url.host, self.cur_url.port, self.cur_url.path
        );
        if !query.is_empty() {
            url.push('?');
            url.push_str(&build_form_body(&query));
        }
        self.fetch_parts_h(url, body, headers)
    }

    fn scan_relation(&mut self, spec: &RelationSpec) -> Result<Finding, String> {
        let mut finding = Finding {
            param: format!("{} [relation]", spec.display()),
            ..Default::default()
        };
        let mut baselines = Vec::new();
        for _ in 0..3 {
            let (_, fp) = self.fetch_baseline()?;
            baselines.push(fp);
        }
        let baseline = baselines[0].clone();
        let (raw_stability, stability) = baseline_stability(&baselines);
        let _ = raw_stability;
        if stability < 0.85 {
            finding.evidence.push(format!(
                "baseline unstable (min sim {stability:.2}); relational oracle would be unreliable"
            ));
            return Ok(finding);
        }
        finding.evidence.push(format!(
            "baseline stable (status {}, {} bytes); canary value supplied by operator",
            baseline.status, baseline.len
        ));
        let is_json = matches!(self.cur_body, Some(BodyKind::Json(_)) | Some(BodyKind::GraphQL(_)));
        let mut relation_score = 0;
        for pair in relation_probe_pairs(spec, is_json) {
            let mut true_sims = Vec::new();
            let mut false_sims = Vec::new();
            for _ in 0..self.cfg.repeats {
                let (_, t) = self.fetch_relation(&pair.true_payload)?;
                let (_, f) = self.fetch_relation(&pair.false_payload)?;
                true_sims.push(nearest_baseline_sim(&baselines, &t));
                false_sims.push(nearest_baseline_sim(&baselines, &f));
            }
            if let Some(ev) = self.oracle_evidence(pair.label, &baseline, &true_sims, &false_sims) {
                relation_score += 35;
                finding.evidence.push(ev);
            }
        }
        if relation_score > 0 {
            finding.score += relation_score.min(70);
            finding.evidence.push(
                "orm relational leak: filtering through this relation is interpreted; verify with a second tenant whether the field should be filterable".to_string(),
            );
        }
        finding.score = finding.score.min(100);
        Ok(finding)
    }

    /// One side of the cross-tenant check: authenticated as the owner of
    /// `own`, filter through the relation by `cross` (the other tenant's
    /// canary). Confirmed only if the filter is interpreted (own matches
    /// baseline, nomatch empties), the cross response is reproducibly
    /// non-empty (diverges from nomatch), and it is not identical to the
    /// baseline (which would mean the filter is simply ignored).
    fn cross_tenant_side(
        &mut self,
        own: &RelationSpec,
        cross: &RelationSpec,
        headers: Option<&[(String, String)]>,
        label: &str,
    ) -> Result<(i32, Vec<String>), String> {
        let is_json = matches!(self.cur_body, Some(BodyKind::Json(_)) | Some(BodyKind::GraphQL(_)));
        let own_pair = relation_probe_pairs(own, is_json).into_iter().next().unwrap();
        let cross_pair = relation_probe_pairs(cross, is_json).into_iter().next().unwrap();
        let mut baselines = Vec::new();
        for _ in 0..3 {
            let (_, fp) = self.fetch_baseline_h(headers)?;
            baselines.push(fp);
        }
        let baseline = baselines[0].clone();
        let (raw_stability, stability) = baseline_stability(&baselines);
        let _ = raw_stability;
        if stability < 0.85 {
            return Ok((0, vec![format!(
                "{label}: baseline unstable (min sim {stability:.2}); cross-tenant check unreliable"
            )]));
        }
        let mut own_min = 1.0_f64;
        let mut nomatch_max = 0.0_f64;
        let mut cross_vs_nomatch_max = 0.0_f64;
        let mut cross_vs_nomatch_min = 1.0_f64;
        let mut cross_vs_baseline_max = 0.0_f64;
        let mut cross_status_ok = true;
        for _ in 0..self.cfg.repeats {
            let (_, own_fp) = self.fetch_relation_h(&own_pair.true_payload, headers)?;
            let (_, nomatch_fp) = self.fetch_relation_h(&own_pair.false_payload, headers)?;
            let (_, cross_fp) = self.fetch_relation_h(&cross_pair.true_payload, headers)?;
            own_min = own_min.min(nearest_baseline_sim(&baselines, &own_fp));
            nomatch_max = nomatch_max.max(nearest_baseline_sim(&baselines, &nomatch_fp));
            let cvn = similarity(&cross_fp, &nomatch_fp);
            cross_vs_nomatch_max = cross_vs_nomatch_max.max(cvn);
            cross_vs_nomatch_min = cross_vs_nomatch_min.min(cvn);
            cross_vs_baseline_max = cross_vs_baseline_max.max(nearest_baseline_sim(&baselines, &cross_fp));
            cross_status_ok &= cross_fp.status == baseline.status;
        }
        let interpreted = own_min >= 0.85 && nomatch_max <= 0.70;
        let metrics = format!(
            "own~baseline {own_min:.2}, nomatch~baseline {nomatch_max:.2}, cross~nomatch {cross_vs_nomatch_max:.2}, cross~baseline {cross_vs_baseline_max:.2}, {} repetitions",
            self.cfg.repeats
        );
        if interpreted && cross_status_ok && cross_vs_nomatch_max <= 0.70 && cross_vs_baseline_max < 0.97 {
            Ok((90, vec![format!(
                "{label}: CROSS-TENANT CONFIRMED — filtering by the other tenant's canary returns a distinct non-empty result set ({metrics})"
            )]))
        } else if interpreted && cross_vs_nomatch_min >= 0.85 {
            Ok((30, vec![format!(
                "{label}: filter interpreted but tenant scope holds — cross canary returns the empty set ({metrics})"
            )]))
        } else {
            Ok((0, vec![format!(
                "{label}: cross-tenant inconclusive — filter ignored or response indistinguishable ({metrics})"
            )]))
        }
    }

    fn scan_cross_tenant(
        &mut self,
        own: &RelationSpec,
        cross: &RelationSpec,
    ) -> Result<Finding, String> {
        let mut finding = Finding {
            param: format!("{} [cross-tenant]", own.display()),
            ..Default::default()
        };
        let (score_a, evidence_a) =
            self.cross_tenant_side(own, cross, None, "tenant A identity")?;
        finding.score = finding.score.max(score_a);
        finding.evidence.extend(evidence_a);
        if let Some(headers_b) = tenant_b_identity_headers(self.cfg) {
            let (score_b, evidence_b) = self.cross_tenant_side(
                cross, own, Some(&headers_b), "tenant B identity",
            )?;
            finding.score = finding.score.max(score_b);
            finding.evidence.extend(evidence_b);
        }
        Ok(finding)
    }

    /// Send a raw request template after placeholder substitution.
    /// `extra_headers` are appended to the template headers; when
    /// `strip_identity` is set, the template's Cookie/Authorization are
    /// dropped first so an explicit trigger identity replaces them.
    fn fetch_template(
        &mut self,
        template: &str,
        substitutions: &[(&str, &str)],
        extra_headers: &[(String, String)],
        strip_identity: bool,
        scheme: Option<&str>,
    ) -> Result<(Response, Fingerprint), String> {
        let mut text = template.to_string();
        for (placeholder, value) in substitutions {
            text = text.replace(placeholder, value);
        }
        let raw = parse_raw_request(&text, scheme)?;
        let mut headers: Vec<(String, String)> = raw.headers.into_iter()
            .filter(|(k, _)| !strip_identity
                || (!k.eq_ignore_ascii_case("cookie") && !k.eq_ignore_ascii_case("authorization")))
            .collect();
        headers.extend(extra_headers.iter().cloned());
        merge_cookies(&mut headers, &[]);
        let mut url = format!("{}://{}:{}{}", raw.url.scheme, raw.url.host, raw.url.port, raw.url.path);
        if !raw.url.params.is_empty() {
            url.push('?');
            url.push_str(&build_form_body(&raw.url.params));
        }
        let body = match &raw.body {
            Some(BodyKind::Json(v)) | Some(BodyKind::GraphQL(v)) => {
                Some((v.to_string(), "application/json".to_string()))
            }
            Some(BodyKind::Form(params)) => {
                Some((build_form_body(params), "application/x-www-form-urlencoded".to_string()))
            }
            Some(BodyKind::Raw(raw_body, ct)) => Some((raw_body.clone(), ct.clone())),
            None => None,
        };
        self.fetch_parts_m(url, body, Some(&headers), &raw.method)
    }

    fn scan_second_order(&mut self) -> Result<Finding, String> {
        let so = self.cfg.second_order.as_ref().unwrap();
        let store_template = so.store_template.clone();
        let trigger_template = so.trigger_template.clone();
        let scheme = so.scheme.clone();
        let wait_ms = so.wait_ms;
        let poll = so.poll;
        // Trigger identity: explicit trigger headers/cookies replace the
        // store identity; otherwise both sides share cfg headers.
        let trigger_identity = trigger_identity_headers(self.cfg);
        let store_headers = self.cfg.headers.clone();
        let trigger_headers = trigger_identity.clone().unwrap_or_else(|| self.cfg.headers.clone());
        let strip_trigger = trigger_identity.is_some();

        let mut finding = Finding {
            param: "second-order [store->trigger]".to_string(),
            ..Default::default()
        };
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut benign_marker_all = true;
        let mut true_marker_all = true;
        let mut false_marker_any = false;
        let mut error_diff_all = true;
        let mut true_sim_min = 1.0_f64;
        let mut false_sim_max = 0.0_f64;
        for repeat in 0..self.cfg.repeats {
            let base = format!("sh{}x{}r{}", std::process::id(), secs, repeat);
            let mut results: Vec<(&str, String, Response, Fingerprint)> = Vec::new();
            for (label, canary, payload) in second_order_variants(&base) {
                let (store_resp, _) = self.fetch_template(
                    &store_template,
                    &[("{{payload}}", payload.as_str())],
                    &store_headers,
                    false,
                    scheme.as_deref(),
                )?;
                if store_resp.status >= 400 {
                    finding.evidence.push(format!(
                        "repeat {repeat} {label}: store returned status {}", store_resp.status
                    ));
                }
                if wait_ms > 0 {
                    std::thread::sleep(Duration::from_millis(wait_ms));
                }
                // Poll the trigger while waiting for the marker on the
                // variants that should produce one (async jobs).
                let expect_marker = label == "benign" || label == "true";
                let mut trigger_result = None;
                for attempt in 0..poll {
                    let result = self.fetch_template(
                        &trigger_template,
                        &[("{{canary}}", canary.as_str())],
                        &trigger_headers,
                        strip_trigger,
                        scheme.as_deref(),
                    )?;
                    let found = result.0.body.contains(&canary);
                    trigger_result = Some(result);
                    if !expect_marker || found || attempt + 1 == poll {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(self.cfg.delay_ms.max(100)));
                }
                let (resp, _) = trigger_result.unwrap();
                // Normalize the canary token itself out of the fingerprint
                // so benign/true responses compare on structure, not on
                // the distinct marker values.
                let fp = fingerprint(&Response {
                    status: resp.status,
                    body: resp.body.replace(&canary, "shcanary"),
                    elapsed_ms: resp.elapsed_ms,
                });
                results.push((label, canary, resp, fp));
            }
            let get = |label: &str| results.iter().find(|(l, _, _, _)| *l == label).unwrap();
            let benign = get("benign");
            let true_r = get("true");
            let false_r = get("false");
            let error_r = get("error");
            benign_marker_all &= benign.2.body.contains(&benign.1);
            true_marker_all &= true_r.2.body.contains(&true_r.1);
            false_marker_any |= false_r.2.body.contains(&false_r.1);
            let error_diff = sql_error(&error_r.2.body).is_some()
                || error_r.2.status != benign.2.status;
            error_diff_all &= error_diff;
            true_sim_min = true_sim_min.min(similarity(&benign.3, &true_r.3));
            false_sim_max = false_sim_max.max(similarity(&benign.3, &false_r.3));
            finding.evidence.push(format!(
                "repeat {repeat}: benign marker {}, true marker {}, false marker {}, error differential {}, true~benign {:.2}, false~benign {:.2}",
                benign.2.body.contains(&benign.1),
                true_r.2.body.contains(&true_r.1),
                false_r.2.body.contains(&false_r.1),
                error_diff,
                similarity(&benign.3, &true_r.3),
                similarity(&benign.3, &false_r.3),
            ));
        }
        if !benign_marker_all {
            finding.evidence.push(
                "second-order inconclusive: benign canary never reached the trigger response (wrong trigger, async beyond poll, or marker not echoed)".to_string(),
            );
        } else if true_marker_all && !false_marker_any && true_sim_min >= 0.70 {
            finding.score = if error_diff_all { 100 } else { 90 };
            finding.evidence.push(
                "SECOND-ORDER CONFIRMED: stored true payload keeps the record in the trigger result, stored false payload removes it, reproducibly".to_string(),
            );
        } else if error_diff_all && !false_marker_any {
            finding.score = 40;
            finding.evidence.push(
                "second-order possible: stored quote breaks the trigger query, but the boolean oracle did not validate".to_string(),
            );
        } else {
            finding.evidence.push(
                "stored data reaches the trigger but no second-order oracle: false payload still returns the record (literal handling)".to_string(),
            );
        }
        Ok(finding)
    }

    /// Adaptive A/B validation: rounds run sequentially and stop as soon
    /// as the oracle is confirmed twice or rejected twice, instead of
    /// always spending the full repetition budget.
    /// Returns (evidence, rounds_used, confirmed).
    fn boolean_pair_adaptive(
        &mut self,
        param: &TargetParam,
        baselines: &[Fingerprint],
        label: &str,
        true_value: &str,
        false_value: &str,
        use_cluster: bool,
    ) -> Result<(Option<String>, usize, bool), String> {
        let mut true_sims = Vec::new();
        let mut false_sims = Vec::new();
        let mut rounds = 0usize;
        for _ in 0..self.cfg.repeats {
            let (_, t) = self.fetch_value(param, true_value)?;
            let (_, f) = self.fetch_value(param, false_value)?;
            true_sims.push(oracle_sim(baselines, &t, use_cluster));
            false_sims.push(oracle_sim(baselines, &f, use_cluster));
            rounds += 1;
            if rounds >= 2 {
                let t_min = true_sims.iter().cloned().fold(1.0_f64, f64::min);
                let f_max = false_sims.iter().cloned().fold(0.0_f64, f64::max);
                if oracle_confirmed(t_min, f_max) {
                    break;
                }
                // Rejected: true and false behave the same twice.
                let no_signal = true_sims.iter().zip(&false_sims)
                    .all(|(t, f)| (t - f).abs() < 0.08);
                if no_signal {
                    break;
                }
            }
        }
        let t_min = true_sims.iter().cloned().fold(1.0_f64, f64::min);
        let f_max = false_sims.iter().cloned().fold(0.0_f64, f64::max);
        if oracle_confirmed(t_min, f_max) {
            let conf = oracle_confidence(t_min, f_max, rounds);
            Ok((Some(format!(
                "{label}: true~baseline (min sim {t_min:.2}), false diverges (max sim {f_max:.2}), {rounds} A/B rounds, confidence {conf:.2}"
            )), rounds, true))
        } else {
            Ok((None, rounds, false))
        }
    }

    fn scan_param(&mut self, param: &TargetParam) -> Result<Finding, String> {
        let name = param.leaf.clone();
        let value = param.value.clone();
        let mut finding = Finding { param: param.label(), ..Default::default() };

        let requests_before = self.requests;
        // Baseline stability first: an unstable endpoint cannot produce an
        // oracle. Adaptive: two samples, a third only when borderline.
        let mut baselines = Vec::new();
        for _ in 0..2 {
            let (_, fp) = self.fetch_baseline()?;
            baselines.push(fp);
        }
        let (_, borderline) = baseline_stability(&baselines);
        if (0.70..0.95).contains(&borderline) {
            let (_, fp) = self.fetch_baseline()?;
            baselines.push(fp);
        }
        let baseline = baselines[0].clone();
        let (raw_stability, stability) = baseline_stability(&baselines);
        let _ = raw_stability;
        if stability < 0.85 {
            finding.evidence.push(format!(
                "baseline unstable (min sim {stability:.2}); oracle results would be unreliable, skipping strong claims"
            ));
            return Ok(finding);
        }
        finding.evidence.push(format!(
            "baseline stable (status {}, {} bytes, cluster sim {stability:.2}, raw sim {raw_stability:.2})",
            baseline.status, baseline.len
        ));
        // Volatile baseline (timestamps/ids/rotating content): compare
        // oracles on cluster tokens. Stable baseline: raw tokens, so the
        // order oracle keeps real ids.
        let use_cluster = raw_stability < 0.85;

        // 1) Syntax-break / error differential (weak signal alone), and
        // context inference for the adaptive oracle.
        let mut quote_error = false;
        for probe in [format!("{value}'"), format!("{value}\"")] {
            let (r, fp) = self.fetch_value(param, &probe)?;
            if let Some(sig) = sql_error(&r.body) {
                quote_error = true;
                finding.score += 25;
                finding.evidence.push(format!("error differential: probe produced SQL error signature '{sig}' (status {})", r.status));
                break;
            } else if fp.status >= 500 && baseline.status < 500 {
                finding.score += 15;
                finding.evidence.push(format!("error differential: probe status {} vs baseline {}", fp.status, baseline.status));
                break;
            }
        }
        let (context, context_conf, context_reason) = infer_context(&name, &value, quote_error);

        // 2) Adaptive oracle: probe the inferred context first, stop at
        // the first reproducible confirmation, skip the other contexts.
        let string_pair = ("boolean/string", format!("{value}' AND '1'='1"), format!("{value}' AND '1'='2"), 70);
        let numeric_pair = ("boolean/numeric", format!("{value} AND 1=1"), format!("{value} AND 1=2"), 70);
        let order_pair = (
            "identifier/order-oracle",
            format!("(CASE WHEN 1=1 THEN {value} ELSE id END)"),
            format!("(CASE WHEN 1=2 THEN {value} ELSE id END)"),
            70,
        );
        let candidates: Vec<(&str, String, String, i32)> = match context {
            SqlContext::Str => vec![string_pair, numeric_pair],
            SqlContext::Numeric => vec![numeric_pair, string_pair],
            SqlContext::Identifier => vec![order_pair, string_pair, numeric_pair],
        };
        let mut confirmed_label: Option<&str> = None;
        let mut skipped: Vec<&str> = Vec::new();
        for (label, t, f, points) in &candidates {
            if confirmed_label.is_some() {
                skipped.push(label);
                continue;
            }
            if *label == "identifier/order-oracle" {
                let (r, fp) = self.fetch_value(param, "__sqlhound_invalid__")?;
                if fp.status != baseline.status || sql_error(&r.body).is_some() {
                    finding.score += 20;
                    finding.evidence.push(format!(
                        "dynamic identifier: invalid identifier changed response (status {} vs baseline {})",
                        fp.status, baseline.status
                    ));
                }
            }
            let (evidence, _rounds, confirmed) =
                self.boolean_pair_adaptive(param, &baselines, label, t, f, use_cluster)?;
            if confirmed {
                confirmed_label = Some(label);
                finding.score += points;
                if let Some(ev) = evidence {
                    finding.evidence.push(ev);
                }
            }
        }
        finding.evidence.push(format!(
            "adaptive oracle: context={} (confidence {context_conf:.2}, {context_reason}){}{}",
            context.label(),
            match confirmed_label {
                Some(label) => format!(", confirmed via {label}"),
                None => ", no context confirmed".to_string(),
            },
            if skipped.is_empty() {
                String::new()
            } else {
                format!(", skipped {}", skipped.join(", "))
            },
        ));

        // 3) Type confusion, only while the verdict is still open.
        if finding.score < 70 {
            let (_, fp) = self.fetch_duplicate(param)?;
            let sim = oracle_sim(&baselines, &fp, use_cluster);
            if sim <= 0.70 {
                finding.score += 10;
                finding.evidence.push(format!(
                    "type confusion surface: duplicated parameter/key diverges from baseline (sim {sim:.2}); manual review needed"
                ));
            }
        }

        // 5) ORM operator/lookup probes, opt-in only. Each validated pair
        // is worth 35, capped at 70: one dialect alone stays "possible",
        // two independent dialects make a reproducible ORM oracle.
        if self.cfg.orm_probes {
            let mut orm_score = 0;
            for pair in orm_probe_pairs(param) {
                if let Some(ev) = self.boolean_pair_probe(param, &baselines, &pair, use_cluster)? {
                    orm_score += 35;
                    finding.evidence.push(ev);
                }
            }
            if orm_score > 0 {
                finding.score += orm_score.min(70);
                finding.evidence.push(
                    "orm leak: backend interprets operator/lookup filters on this field; check which fields and relations are filterable".to_string(),
                );
            }
        }

        // 6) Bounded timing, opt-in only. Interleaved AB/BA sampling to
        // cancel drift, at least 3 pairs, robust verdict (median delta,
        // full separation, MAD-based z-score).
        if self.cfg.allow_timing {
            let samples = self.cfg.repeats.max(3);
            let mut slow = Vec::new();
            let mut fast = Vec::new();
            for i in 0..samples {
                let slow_payload = format!("{value}' AND SLEEP(2)-- -");
                let fast_payload = format!("{value}' AND SLEEP(0)-- -");
                if i % 2 == 0 {
                    let (_, fp) = self.fetch_value(param, &slow_payload)?;
                    slow.push(fp.elapsed_ms);
                    let (_, fp) = self.fetch_value(param, &fast_payload)?;
                    fast.push(fp.elapsed_ms);
                } else {
                    let (_, fp) = self.fetch_value(param, &fast_payload)?;
                    fast.push(fp.elapsed_ms);
                    let (_, fp) = self.fetch_value(param, &slow_payload)?;
                    slow.push(fp.elapsed_ms);
                }
            }
            let s = timing_stats(&slow);
            let f = timing_stats(&fast);
            let (confirmed, delta, z) = timing_verdict(&slow, &fast);
            let stats = format!(
                "slow median {}ms (MAD {}, range {}-{}ms, n={}), control median {}ms (MAD {}, range {}-{}ms, n={}), delta {delta}ms, robust z {z:.1}",
                s.median, s.mad, s.min, s.max, s.n,
                f.median, f.mad, f.min, f.max, f.n,
            );
            if confirmed {
                finding.score += 50;
                finding.evidence.push(format!("timing oracle: {stats}"));
            } else if delta >= 1000 {
                finding.score += 15;
                finding.evidence.push(format!(
                    "timing signal inconclusive (delta without separation/robust z): {stats}"
                ));
            }
        }

        finding.score = finding.score.min(100);
        finding.evidence.push(format!(
            "requests used for this parameter: {}",
            self.requests - requests_before
        ));
        Ok(finding)
    }
}

/// One scan task discovered by the crawler: a parameter on a specific
/// endpoint (link with query, or form field).
struct CrawlTask {
    param: TargetParam,
    url: Url,
    method: String,
    body: Option<BodyKind>,
    source: String,
}

#[derive(Debug, Clone)]
struct FormDef {
    action: String,
    method: String,
    fields: Vec<(String, String, String)>, // name, value, input type
}

/// A form as discovered on a crawled page, with its action resolved
/// same-origin. The canary graph plants into these.
#[derive(Debug, Clone)]
struct DiscoveredForm {
    page: Url,
    action: Url,
    method: String,
    fields: Vec<(String, String, String)>, // name, value, input type
}

struct CrawlOutcome {
    tasks: Vec<CrawlTask>,
    /// Visited pages with their response bodies, in visit order.
    pages: Vec<(Url, String)>,
    forms: Vec<DiscoveredForm>,
    api_stats: ApiDiscoveryStats,
}

#[derive(Debug, Default, Clone)]
struct ApiDiscoveryStats {
    scripts: usize,
    js_tasks: usize,
    openapi_docs: usize,
    openapi_tasks: usize,
    graphql_endpoints: usize,
    graphql_tasks: usize,
}

fn html_attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut search = 0;
    while let Some(pos) = lower[search..].find(name) {
        let start = search + pos;
        let before_ok = start == 0
            || matches!(lower.as_bytes()[start - 1], b' ' | b'\t' | b'\n' | b'<');
        let rest = &tag[start + name.len()..];
        let rest_trim = rest.trim_start();
        if before_ok && rest_trim.starts_with('=') {
            let value = rest_trim[1..].trim_start();
            if let Some(stripped) = value.strip_prefix('"') {
                return stripped.split('"').next().map(|v| v.to_string());
            }
            if let Some(stripped) = value.strip_prefix('\'') {
                return stripped.split('\'').next().map(|v| v.to_string());
            }
            return value
                .split(|c: char| c.is_whitespace() || c == '>')
                .next()
                .map(|v| v.to_string());
        }
        search = start + name.len();
    }
    None
}

fn extract_links(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut search = 0;
    while let Some(pos) = lower[search..].find("<a") {
        let start = search + pos;
        let end = lower[start..].find('>').map(|e| start + e).unwrap_or(html.len());
        if let Some(href) = html_attr(&html[start..end], "href") {
            out.push(href);
        }
        search = end + 1;
    }
    out
}

fn parse_forms(html: &str) -> Vec<FormDef> {
    let lower = html.to_ascii_lowercase();
    let mut forms = Vec::new();
    let mut search = 0;
    while let Some(pos) = lower[search..].find("<form") {
        let start = search + pos;
        let tag_end = lower[start..].find('>').map(|e| start + e).unwrap_or(html.len());
        let tag = &html[start..tag_end];
        let action = html_attr(tag, "action").unwrap_or_default();
        let method = html_attr(tag, "method")
            .unwrap_or_else(|| "get".into())
            .to_ascii_uppercase();
        let close = lower[tag_end..]
            .find("</form")
            .map(|e| tag_end + e)
            .unwrap_or(html.len());
        let inner = &html[tag_end..close];
        let inner_lower = inner.to_ascii_lowercase();
        let mut fields = Vec::new();
        let mut fsearch = 0;
        while let Some(fpos) = inner_lower[fsearch..].find("<input") {
            let fstart = fsearch + fpos;
            let fend = inner_lower[fstart..]
                .find('>')
                .map(|e| fstart + e)
                .unwrap_or(inner.len());
            let ftag = &inner[fstart..fend];
            if let Some(name) = html_attr(ftag, "name") {
                let value = html_attr(ftag, "value").unwrap_or_default();
                let itype = html_attr(ftag, "type")
                    .unwrap_or_else(|| "text".into())
                    .to_ascii_lowercase();
                fields.push((name, value, itype));
            }
            fsearch = fend + 1;
        }
        // Textareas are classic second-order / stored surfaces.
        let mut tsearch = 0;
        while let Some(tpos) = inner_lower[tsearch..].find("<textarea") {
            let tstart = tsearch + tpos;
            let tend = inner_lower[tstart..]
                .find('>')
                .map(|e| tstart + e)
                .unwrap_or(inner.len());
            if let Some(name) = html_attr(&inner[tstart..tend], "name") {
                fields.push((name, String::new(), "textarea".into()));
            }
            tsearch = tend + 1;
        }
        forms.push(FormDef { action, method, fields });
        search = close + 1;
    }
    forms
}

fn is_csrf_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("csrf") || n.contains("authenticity") || n == "_token" || n.ends_with("_token")
}

fn is_testable_input(itype: &str) -> bool {
    matches!(
        itype,
        "text" | "search" | "number" | "hidden" | "email" | "url" | "tel" | "textarea" | ""
    )
}

fn default_field_value(name: &str, value: &str, itype: &str) -> String {
    if !value.is_empty() {
        return value.to_string();
    }
    if itype == "number" || name.to_ascii_lowercase().ends_with("id") {
        "1".into()
    } else if itype == "email" {
        "alice@example.test".into()
    } else {
        "books".into()
    }
}

/// Resolve a possibly-relative href/action against the page URL.
/// Returns None for non-http schemes, fragments, and cross-origin targets.
fn resolve_url(base: &Url, href: &str) -> Option<Url> {
    resolve_url_inner(base, href, false)
}

/// Same-origin resolution that keeps static assets (JS bundles).
fn resolve_asset_url(base: &Url, href: &str) -> Option<Url> {
    resolve_url_inner(base, href, true)
}

fn resolve_url_inner(base: &Url, href: &str, allow_static: bool) -> Option<Url> {
    let href = href.trim();
    if href.is_empty() || href.starts_with('#') {
        return None;
    }
    let lower = href.to_ascii_lowercase();
    if lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("javascript:")
        || lower.starts_with("data:")
    {
        return None;
    }
    let no_frag = href.split('#').next().unwrap_or("");
    let absolute = if lower.starts_with("http://") || lower.starts_with("https://") {
        no_frag.to_string()
    } else if let Some(rest) = no_frag.strip_prefix("//") {
        format!("{}://{}", base.scheme, rest)
    } else if no_frag.starts_with('/') {
        format!("{}://{}:{}{}", base.scheme, base.host, base.port, no_frag)
    } else if let Some(q) = no_frag.strip_prefix('?') {
        format!("{}://{}:{}{}?{}", base.scheme, base.host, base.port, base.path, q)
    } else {
        let dir = match base.path.rfind('/') {
            Some(i) => &base.path[..=i],
            None => "/",
        };
        format!("{}://{}:{}{}{}", base.scheme, base.host, base.port, dir, no_frag)
    };
    let url = parse_url(&absolute).ok()?;
    if url.scheme != base.scheme || url.host != base.host || url.port != base.port {
        return None;
    }
    // Skip static assets unless the caller is mining JS bundles.
    if !allow_static {
        let path_lower = url.path.to_ascii_lowercase();
        if [".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".pdf"]
            .iter()
            .any(|ext| path_lower.ends_with(ext))
        {
            return None;
        }
    }
    Some(url)
}

fn url_to_string(url: &Url) -> String {
    let mut full = format!("{}://{}:{}{}", url.scheme, url.host, url.port, url.path);
    if !url.params.is_empty() {
        full.push('?');
        full.push_str(&build_form_body(&url.params));
    }
    full
}

fn url_key(url: &Url) -> String {
    let mut key = url.path.clone();
    if !url.params.is_empty() {
        let names: Vec<&str> = url.params.iter().map(|(n, _)| n.as_str()).collect();
        key.push('?');
        key.push_str(&names.join("&"));
    }
    key
}

/// BFS same-origin crawl from the seed URL. Discovers links with query
/// parameters and HTML forms; returns deduplicated scan tasks by
/// method + path + parameter-name signature.
fn crawl(scanner: &mut Scanner, cfg: &Config) -> CrawlOutcome {
    crawl_with_headers(scanner, cfg, None)
}

/// Same-origin crawl under an explicit identity (None = base identity).
/// The canary graph uses this to discover trigger pages that only the
/// alternate (admin) identity can see.
fn crawl_with_headers(
    scanner: &mut Scanner,
    cfg: &Config,
    headers: Option<&[(String, String)]>,
) -> CrawlOutcome {
    use std::collections::{HashSet, VecDeque};
    let mut queue: VecDeque<(Url, usize)> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut task_sigs: HashSet<String> = HashSet::new();
    let mut form_sigs: HashSet<String> = HashSet::new();
    let mut tasks: Vec<CrawlTask> = Vec::new();
    let mut pages: Vec<(Url, String)> = Vec::new();
    let mut forms: Vec<DiscoveredForm> = Vec::new();
    queue.push_back((cfg.url.clone(), 0));
    visited.insert(url_key(&cfg.url));

    while let Some((page, depth)) = queue.pop_front() {
        if pages.len() >= cfg.crawl_max_pages {
            break;
        }
        let html = match scanner.fetch_page_with_headers(&page, headers) {
            Ok(h) => h,
            Err(_) => continue,
        };
        pages.push((page.clone(), html.clone()));

        // The seed / page itself may carry query parameters.
        if !page.params.is_empty() {
            for param in target_params_for(&page, &None) {
                let sig = format!("GET {} {}", url_key(&page), param.name);
                if task_sigs.insert(sig) {
                    tasks.push(CrawlTask {
                        param,
                        url: page.clone(),
                        method: "GET".into(),
                        body: None,
                        source: "link".into(),
                    });
                }
            }
        }

        for form in parse_forms(&html) {
            let action_url = if form.action.is_empty() {
                Some(page.clone())
            } else {
                resolve_url(&page, &form.action)
            };
            let Some(action_url) = action_url else { continue };
            // Record each distinct form once for the canary graph
            // (same action + field-name signature on several pages is
            // one store surface).
            let form_sig = format!(
                "{} {} {}",
                form.method,
                action_url.path,
                form.fields.iter().map(|(n, _, _)| n.as_str()).collect::<Vec<_>>().join("&")
            );
            if form_sigs.insert(form_sig) {
                forms.push(DiscoveredForm {
                    page: page.clone(),
                    action: action_url.clone(),
                    method: form.method.clone(),
                    fields: form.fields.clone(),
                });
            }
            let fields: Vec<(String, String)> = form
                .fields
                .iter()
                .map(|(name, value, itype)| {
                    (name.clone(), default_field_value(name, value, itype))
                })
                .collect();
            for (idx, (name, _value, itype)) in form.fields.iter().enumerate() {
                if !is_testable_input(itype) || is_csrf_field(name) {
                    continue;
                }
                if form.method == "GET" {
                    let mut url = action_url.clone();
                    url.params = fields.clone();
                    let sig = format!("GET {} {}", url_key(&url), name);
                    if task_sigs.insert(sig) {
                        tasks.push(CrawlTask {
                            param: TargetParam {
                                name: name.clone(),
                                leaf: name.clone(),
                                value: fields[idx].1.clone(),
                                location: Location::Query(idx),
                            },
                            url,
                            method: "GET".into(),
                            body: None,
                            source: "form".into(),
                        });
                    }
                } else {
                    let sig = format!("{} {} {}", form.method, action_url.path, name);
                    if task_sigs.insert(sig) {
                        tasks.push(CrawlTask {
                            param: TargetParam {
                                name: name.clone(),
                                leaf: name.clone(),
                                value: fields[idx].1.clone(),
                                location: Location::Form(idx),
                            },
                            url: action_url.clone(),
                            method: form.method.clone(),
                            body: Some(BodyKind::Form(fields.clone())),
                            source: "form".into(),
                        });
                    }
                }
            }
        }

        if depth < cfg.crawl_depth {
            for href in extract_links(&html) {
                if let Some(next) = resolve_url(&page, &href) {
                    if visited.insert(url_key(&next)) {
                        queue.push_back((next, depth + 1));
                    }
                }
            }
        }
    }
    CrawlOutcome { tasks, pages, forms, api_stats: ApiDiscoveryStats::default() }
}

/// API surface discovery (v1.5): mine same-origin JS bundles and inline
/// scripts for endpoints, ingest OpenAPI JSON documents, and introspect
/// GraphQL query fields. Everything discovered becomes ordinary scan
/// tasks, deduplicated against the classic crawl tasks.
fn extract_script_srcs(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut search = 0;
    while let Some(pos) = lower[search..].find("<script") {
        let start = search + pos;
        let end = lower[start..].find('>').map(|e| start + e).unwrap_or(html.len());
        if let Some(src) = html_attr(&html[start..end], "src") {
            out.push(src);
        }
        search = end + 1;
    }
    out
}

fn extract_inline_scripts(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut search = 0;
    while let Some(pos) = lower[search..].find("<script") {
        let start = search + pos;
        let tag_end = lower[start..].find('>').map(|e| start + e).unwrap_or(html.len());
        let close = lower[tag_end..]
            .find("</script")
            .map(|e| tag_end + e)
            .unwrap_or(html.len());
        if html_attr(&html[start..tag_end], "src").is_none() && close > tag_end + 1 {
            let code = html[tag_end + 1..close].trim();
            if !code.is_empty() {
                out.push(code.to_string());
            }
        }
        search = close + 1;
    }
    out
}

struct JsString {
    value: String,
    start: usize,
    end: usize,
}

/// Parse a JS string literal ('...', "..." or `...`) at `start`.
/// Template placeholders are preserved verbatim as ${...}.
fn parse_js_string(source: &str, start: usize) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    let quote = *bytes.get(start)?;
    if !matches!(quote, b'\'' | b'"' | b'`') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                let esc = *bytes.get(i + 1)?;
                match esc {
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'/' => out.push('/'),
                    other => out.push(other as char),
                }
                i += 2;
            }
            b'$' if quote == b'`' && bytes.get(i + 1) == Some(&b'{') => {
                // Copy the placeholder verbatim, balancing braces.
                let mut depth = 0usize;
                let mut j = i + 1;
                while j < bytes.len() {
                    match bytes[j] {
                        b'{' => depth += 1,
                        b'}' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                break;
                            }
                        }
                        b'\'' | b'"' | b'`' => {
                            if let Some((_, end)) = parse_js_string(source, j) {
                                j = end;
                                continue;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                let end = (j + 1).min(bytes.len());
                out.push_str(&source[i..end]);
                i = end;
            }
            c if c == quote => return Some((out, i + 1)),
            b'\n' if quote != b'`' => return None,
            _ => {
                let ch_len = source[i..].chars().next()?.len_utf8();
                out.push_str(&source[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    None
}

fn extract_js_strings(source: &str) -> Vec<JsString> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 5000 {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            if let Some((value, end)) = parse_js_string(source, i) {
                out.push(JsString { value, start: i, end });
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Simple `const NAME = "..."` string constants, for resolving
/// `${API_BASE}/search` style template endpoints.
fn js_const_strings(source: &str, strings: &[JsString]) -> std::collections::HashMap<String, String> {
    let mut consts = std::collections::HashMap::new();
    for lit in strings {
        if lit.value.contains("${") {
            continue;
        }
        let before = &source[..lit.start];
        let trimmed = before.trim_end();
        if !trimmed.ends_with('=') || trimmed.ends_with("==") {
            continue;
        }
        let name_part = trimmed[..trimmed.len() - 1].trim_end();
        let name: String = name_part
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if !name.is_empty() {
            consts.insert(name, lit.value.clone());
        }
    }
    consts
}

fn substitute_js_consts(
    value: &str,
    consts: &std::collections::HashMap<String, String>,
) -> String {
    let mut out = value.to_string();
    for (name, replacement) in consts {
        out = out.replace(&format!("${{{name}}}"), replacement);
    }
    out
}

fn sample_value_for_name(name: &str) -> String {
    let n = name.to_ascii_lowercase();
    if n.contains("sort") || n.contains("order") {
        "createdAt".into()
    } else if n == "id" || n.ends_with("_id") || n.ends_with("id") && n.len() <= 6 {
        "1".into()
    } else if n.contains("email") {
        "alice@example.test".into()
    } else if n.contains("limit") || n.contains("page") || n.contains("offset") || n.contains("count") {
        "1".into()
    } else if n.contains("status") {
        "paid".into()
    } else if n.contains("date") {
        "2026-01-01".into()
    } else {
        "books".into()
    }
}

/// Normalize a JS endpoint literal into a same-origin URL with sample
/// values for template/query placeholders. None for non-API strings.
fn normalize_js_endpoint(
    raw: &str,
    consts: &std::collections::HashMap<String, String>,
    base: &Url,
) -> Option<Url> {
    let value = substitute_js_consts(raw.trim(), consts);
    let lower = value.to_ascii_lowercase();
    let looks_api = lower.contains("/api/")
        || lower.starts_with("api/")
        || lower.contains("graphql")
        || lower.contains("openapi")
        || lower.contains("swagger");
    if !looks_api {
        return None;
    }
    let candidate = if value.starts_with('/') || lower.starts_with("http://") || lower.starts_with("https://") {
        value.clone()
    } else if lower.starts_with("api/") {
        format!("/{value}")
    } else {
        return None;
    };
    // Path placeholders (${id}, {id}, :id) get a sample segment.
    let (path_part, query_part) = match candidate.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (candidate.clone(), None),
    };
    let (prefix, rest) = if let Some(idx) = path_part.find("://") {
        match path_part[idx + 3..].find('/') {
            Some(slash) => {
                let split = idx + 3 + slash;
                (path_part[..split].to_string(), path_part[split..].to_string())
            }
            None => (path_part.clone(), "/".to_string()),
        }
    } else {
        (String::new(), path_part.clone())
    };
    let mut path = prefix;
    if rest.starts_with('/') {
        path.push('/');
    }
    for segment in rest.split('/').filter(|segment| !segment.is_empty()) {
        if !path.ends_with('/') {
            path.push('/');
        }
        if segment.contains("${") || (segment.starts_with('{') && segment.ends_with('}'))
            || segment.starts_with(':')
        {
            path.push('1');
        } else {
            path.push_str(segment);
        }
    }
    let full = match query_part {
        Some(q) => format!("{path}?{q}"),
        None => path,
    };
    let mut url = resolve_asset_url(base, &full)?;
    for (name, value) in &mut url.params {
        if value.contains("${") || value.is_empty() {
            *value = sample_value_for_name(name);
        }
    }
    Some(url)
}

/// Parse a JS object/array/scalar literal (the JSON.stringify({...}) or
/// axios.post(url, {...}) shape) into a JSON value. Best-effort.
fn parse_js_literal(source: &str, start: usize) -> Option<(Value, usize)> {
    let bytes = source.as_bytes();
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    match *bytes.get(i)? {
        b'\'' | b'"' | b'`' => {
            let (value, end) = parse_js_string(source, i)?;
            if value.contains("${") {
                Some((Value::String("books".into()), end))
            } else {
                Some((Value::String(value), end))
            }
        }
        b'{' => {
            let mut map = serde_json::Map::new();
            let mut j = i + 1;
            loop {
                while j < bytes.len() && (bytes[j].is_ascii_whitespace() || bytes[j] == b',') {
                    j += 1;
                }
                if j >= bytes.len() {
                    return None;
                }
                if bytes[j] == b'}' {
                    return Some((Value::Object(map), j + 1));
                }
                let (key, after_key) = if matches!(bytes[j], b'\'' | b'"') {
                    parse_js_string(source, j)?
                } else {
                    let mut k = j;
                    while k < bytes.len()
                        && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'$'))
                    {
                        k += 1;
                    }
                    if k == j {
                        return None;
                    }
                    (source[j..k].to_string(), k)
                };
                let mut colon = after_key;
                while colon < bytes.len() && bytes[colon].is_ascii_whitespace() {
                    colon += 1;
                }
                if bytes.get(colon) != Some(&b':') {
                    return None;
                }
                let (value, after_value) = parse_js_literal(source, colon + 1)?;
                // Shorthand/placeholder values keep a sample by field name.
                let value = match &value {
                    Value::String(s) if s == "books" => {
                        Value::String(sample_value_for_name(&key))
                    }
                    _ => value,
                };
                map.insert(key, value);
                j = after_value;
            }
        }
        b'[' => {
            let mut items = Vec::new();
            let mut j = i + 1;
            loop {
                while j < bytes.len() && (bytes[j].is_ascii_whitespace() || bytes[j] == b',') {
                    j += 1;
                }
                if j >= bytes.len() {
                    return None;
                }
                if bytes[j] == b']' {
                    return Some((Value::Array(items), j + 1));
                }
                let (value, after) = parse_js_literal(source, j)?;
                items.push(value);
                j = after;
            }
        }
        _ => {
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'-' | b'.' | b'_'))
            {
                j += 1;
            }
            if j == i {
                return None;
            }
            let token = &source[i..j];
            let value = match token {
                "true" => Value::Bool(true),
                "false" => Value::Bool(false),
                "null" | "undefined" => Value::Null,
                _ => token
                    .parse::<i64>()
                    .map(|n| Value::Number(n.into()))
                    .unwrap_or_else(|_| Value::String("books".into())),
            };
            Some((value, j))
        }
    }
}

struct JsDiscovery {
    tasks: Vec<CrawlTask>,
    openapi_urls: Vec<Url>,
    graphql_urls: Vec<Url>,
}

/// Mine one JS source (bundle or inline script) for API endpoints.
fn js_discovery(source: &str, base: &Url, source_label: &str) -> JsDiscovery {
    let strings = extract_js_strings(source);
    let consts = js_const_strings(source, &strings);
    let mut discovery = JsDiscovery {
        tasks: Vec::new(),
        openapi_urls: Vec::new(),
        graphql_urls: Vec::new(),
    };
    for lit in &strings {
        let Some(url) = normalize_js_endpoint(&lit.value, &consts, base) else {
            continue;
        };
        let path_lower = url.path.to_ascii_lowercase();
        if path_lower.contains("openapi") || path_lower.contains("swagger") {
            discovery.openapi_urls.push(url);
            continue;
        }
        if path_lower.contains("graphql") {
            let mut endpoint = url.clone();
            endpoint.params.clear();
            discovery.graphql_urls.push(endpoint);
            continue;
        }
        // Method/body heuristics from the call site around the literal.
        let before_start = lit.start.saturating_sub(80);
        let before_raw = &source[before_start..lit.start];
        // Bound heuristics to the current statement so a later POST in
        // the bundle does not reclassify an earlier GET endpoint.
        let before = before_raw
            .rsplit(';')
            .next()
            .unwrap_or(before_raw)
            .to_ascii_lowercase();
        let after_end = (lit.end + 700).min(source.len());
        let after_full = &source[lit.end..after_end];
        let after = match after_full.find(';') {
            Some(end) => &after_full[..end],
            None => after_full,
        };
        let after_lower = after.to_ascii_lowercase();
        let mut method = "GET".to_string();
        let mut body: Option<BodyKind> = None;
        for verb in ["post", "put", "patch"] {
            if before.contains(&format!(".{verb}("))
                || after_lower.contains(&format!("method: '{verb}'"))
                || after_lower.contains(&format!("method: \"{verb}\""))
                || after_lower.contains(&format!("method:'{verb}'"))
            {
                method = verb.to_ascii_uppercase();
                break;
            }
        }
        if method != "GET" {
            if let Some(pos) = after.find("JSON.stringify(") {
                if let Some((value, _)) = parse_js_literal(after, pos + "JSON.stringify(".len()) {
                    if value.is_object() {
                        body = Some(BodyKind::Json(value));
                    }
                }
            } else if let Some(pos) = after.find('{') {
                if let Some((value, _)) = parse_js_literal(after, pos) {
                    if value.is_object() {
                        body = Some(BodyKind::Json(value));
                    }
                }
            }
        }
        for param in target_params_for(&url, &body) {
            discovery.tasks.push(CrawlTask {
                param,
                url: url.clone(),
                method: method.clone(),
                body: body.clone(),
                source: source_label.to_string(),
            });
        }
    }
    discovery
}

fn resolve_json_ref<'a>(doc: &'a Value, node: &'a Value) -> &'a Value {
    let mut current = node;
    for _ in 0..8 {
        let Some(reference) = current.get("$ref").and_then(|r| r.as_str()) else {
            return current;
        };
        let Some(pointer) = reference.strip_prefix("#/") else {
            return current;
        };
        let mut target = doc;
        for part in pointer.split('/') {
            let key = part.replace("~1", "/").replace("~0", "~");
            match target.get(&key) {
                Some(next) => target = next,
                None => return current,
            }
        }
        current = target;
    }
    current
}

fn sample_from_schema(doc: &Value, schema: &Value, name: &str, depth: usize) -> Option<Value> {
    if depth > 5 {
        return None;
    }
    let schema = resolve_json_ref(doc, schema);
    if let Some(example) = schema.get("example") {
        return Some(example.clone());
    }
    if let Some(default) = schema.get("default") {
        return Some(default.clone());
    }
    if let Some(first) = schema.get("enum").and_then(|e| e.as_array()).and_then(|a| a.first()) {
        return Some(first.clone());
    }
    if let Some(all_of) = schema.get("allOf").and_then(|a| a.as_array()) {
        let mut merged = serde_json::Map::new();
        for part in all_of {
            if let Some(Value::Object(obj)) = sample_from_schema(doc, part, name, depth + 1) {
                merged.extend(obj);
            }
        }
        if !merged.is_empty() {
            return Some(Value::Object(merged));
        }
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(first) = schema.get(key).and_then(|a| a.as_array()).and_then(|a| a.first()) {
            return sample_from_schema(doc, first, name, depth + 1);
        }
    }
    match schema.get("type").and_then(|t| t.as_str()) {
        Some("object") | None if schema.get("properties").is_some() => {
            let properties = schema.get("properties")?.as_object()?;
            let mut map = serde_json::Map::new();
            for (key, prop_schema) in properties.iter().take(20) {
                if let Some(value) = sample_from_schema(doc, prop_schema, key, depth + 1) {
                    map.insert(key.clone(), value);
                }
            }
            if map.is_empty() {
                None
            } else {
                Some(Value::Object(map))
            }
        }
        Some("array") => {
            let items = schema.get("items")?;
            sample_from_schema(doc, items, name, depth + 1)
                .map(|value| Value::Array(vec![value]))
        }
        Some("integer") | Some("number") => Some(Value::Number(1.into())),
        Some("boolean") => Some(Value::Bool(true)),
        Some("string") => {
            let format = schema.get("format").and_then(|f| f.as_str()).unwrap_or("");
            let value = match format {
                "email" => "alice@example.test".to_string(),
                "date" => "2026-01-01".to_string(),
                "date-time" => "2026-01-01T00:00:00Z".to_string(),
                "uuid" => "00000000-0000-4000-8000-000000000001".to_string(),
                _ => sample_value_for_name(name),
            };
            Some(Value::String(value))
        }
        _ => None,
    }
}

/// Scan tasks from an OpenAPI JSON document. GET/POST/PUT/PATCH only;
/// DELETE is never probed. Returns (tasks, operations inspected).
fn openapi_tasks(doc: &Value, doc_url: &Url) -> (Vec<CrawlTask>, usize) {
    let mut tasks = Vec::new();
    let mut operations = 0usize;
    let Some(paths) = doc.get("paths").and_then(|p| p.as_object()) else {
        return (tasks, operations);
    };
    // Server base path, same-origin only.
    let mut base_prefix = String::new();
    if let Some(server_url) = doc
        .get("servers")
        .and_then(|s| s.as_array())
        .and_then(|a| a.first())
        .and_then(|s| s.get("url"))
        .and_then(|u| u.as_str())
    {
        if server_url.starts_with('/') {
            base_prefix = server_url.trim_end_matches('/').to_string();
        } else if let Some(resolved) = resolve_asset_url(doc_url, server_url) {
            base_prefix = resolved.path.trim_end_matches('/').to_string();
            if base_prefix == "/" {
                base_prefix.clear();
            }
        } else {
            return (tasks, operations);
        }
    }
    for (path_template, path_item) in paths {
        let path_item = resolve_json_ref(doc, path_item);
        for method in ["get", "post", "put", "patch"] {
            let Some(operation) = path_item.get(method) else {
                continue;
            };
            operations += 1;
            // Merge path-level and operation-level parameters.
            let mut parameters: Vec<&Value> = Vec::new();
            for source in [path_item.get("parameters"), operation.get("parameters")] {
                if let Some(list) = source.and_then(|p| p.as_array()) {
                    parameters.extend(list.iter());
                }
            }
            let mut path = format!("{base_prefix}{path_template}");
            let mut query: Vec<(String, String)> = Vec::new();
            for raw_param in parameters {
                let param = resolve_json_ref(doc, raw_param);
                let Some(name) = param.get("name").and_then(|n| n.as_str()) else {
                    continue;
                };
                let location = param.get("in").and_then(|i| i.as_str()).unwrap_or("");
                let schema = param.get("schema").cloned().unwrap_or(Value::Null);
                let sample = param
                    .get("example")
                    .cloned()
                    .or_else(|| sample_from_schema(doc, &schema, name, 0))
                    .and_then(|v| scalar_to_string(&v))
                    .unwrap_or_else(|| sample_value_for_name(name));
                match location {
                    "path" => {
                        path = path.replace(&format!("{{{name}}}"), &sample);
                    }
                    "query" => {
                        if !query.iter().any(|(n, _)| n == name) {
                            query.push((name.to_string(), sample));
                        }
                    }
                    _ => {}
                }
            }
            // Any remaining {placeholder} gets a sample segment.
            while let Some(open) = path.find('{') {
                let Some(close) = path[open..].find('}').map(|c| open + c) else {
                    break;
                };
                path.replace_range(open..=close, "1");
            }
            let mut url = doc_url.clone();
            url.path = path;
            url.params = query;
            let mut body: Option<BodyKind> = None;
            if method != "get" {
                if let Some(request_body) = operation.get("requestBody") {
                    let request_body = resolve_json_ref(doc, request_body);
                    if let Some(content) = request_body.get("content").and_then(|c| c.as_object()) {
                        for (media_type, media) in content {
                            let Some(schema) = media.get("schema") else {
                                continue;
                            };
                            let Some(sample) = sample_from_schema(doc, schema, "body", 0) else {
                                continue;
                            };
                            if media_type.contains("json") && sample.is_object() {
                                body = Some(BodyKind::Json(sample));
                                break;
                            }
                            if media_type.contains("form") {
                                if let Value::Object(obj) = sample {
                                    let fields: Vec<(String, String)> = obj
                                        .iter()
                                        .filter_map(|(k, v)| {
                                            scalar_to_string(v).map(|s| (k.clone(), s))
                                        })
                                        .collect();
                                    if !fields.is_empty() {
                                        body = Some(BodyKind::Form(fields));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for param in target_params_for(&url, &body) {
                tasks.push(CrawlTask {
                    param,
                    url: url.clone(),
                    method: method.to_ascii_uppercase(),
                    body: body.clone(),
                    source: "openapi".to_string(),
                });
            }
        }
    }
    (tasks, operations)
}

const GRAPHQL_INTROSPECTION_QUERY: &str = "query { __schema { queryType { name } types { name kind fields { name args { name defaultValue type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } inputFields { name defaultValue type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } enumValues { name } } } }";

fn graphql_unwrap_type<'a>(type_ref: &'a Value) -> (String, String) {
    let kind = type_ref.get("kind").and_then(|k| k.as_str()).unwrap_or("");
    if matches!(kind, "NON_NULL" | "LIST") {
        if let Some(inner) = type_ref.get("ofType") {
            return graphql_unwrap_type(inner);
        }
    }
    (
        kind.to_string(),
        type_ref.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string(),
    )
}

/// Build an inline literal for one GraphQL argument. Returns
/// (literal, carries_string) or None when no plausible value exists.
fn graphql_arg_literal(
    types: &std::collections::HashMap<String, &Value>,
    name: &str,
    type_ref: &Value,
    default_value: Option<&Value>,
    depth: usize,
) -> Option<(String, bool)> {
    if depth > 4 {
        return None;
    }
    if let Some(default) = default_value.and_then(|d| d.as_str()) {
        if let Some((decoded, _)) = parse_graphql_string(default, 0) {
            let encoded = serde_json::to_string(&decoded).ok()?;
            return Some((encoded, true));
        }
        return Some((default.to_string(), false));
    }
    let (kind, type_name) = graphql_unwrap_type(type_ref);
    match kind.as_str() {
        "SCALAR" => match type_name.as_str() {
            "Int" => Some(("1".into(), false)),
            "Float" => Some(("1.0".into(), false)),
            "Boolean" => Some(("true".into(), false)),
            "ID" => Some(("\"1\"".into(), true)),
            _ => {
                let sample = sample_value_for_name(name);
                Some((serde_json::to_string(&sample).ok()?, true))
            }
        },
        "ENUM" => {
            let first = types
                .get(&type_name)
                .and_then(|t| t.get("enumValues"))
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.get("name"))
                .and_then(|n| n.as_str())?;
            Some((first.to_string(), false))
        }
        "INPUT_OBJECT" => {
            let input_fields = types
                .get(&type_name)
                .and_then(|t| t.get("inputFields"))
                .and_then(|v| v.as_array())?;
            let mut parts = Vec::new();
            let mut carries_string = false;
            for field in input_fields.iter().take(10) {
                let field_name = field.get("name").and_then(|n| n.as_str())?;
                let (literal, field_string) = graphql_arg_literal(
                    types,
                    field_name,
                    field.get("type")?,
                    field.get("defaultValue"),
                    depth + 1,
                )?;
                carries_string |= field_string;
                parts.push(format!("{field_name}: {literal}"));
            }
            Some((format!("{{ {} }}", parts.join(", ")), carries_string))
        }
        _ => None,
    }
}

/// Scan tasks from a GraphQL introspection response: one generated
/// query document per query-root field carrying a string argument.
/// Mutations are never probed (they write).
fn graphql_introspection_tasks(response: &Value, endpoint: &Url) -> Vec<CrawlTask> {
    let mut tasks = Vec::new();
    let Some(schema) = response.get("data").and_then(|d| d.get("__schema")) else {
        return tasks;
    };
    let Some(query_type_name) = schema
        .get("queryType")
        .and_then(|q| q.get("name"))
        .and_then(|n| n.as_str())
    else {
        return tasks;
    };
    let mut types: std::collections::HashMap<String, &Value> = std::collections::HashMap::new();
    if let Some(list) = schema.get("types").and_then(|t| t.as_array()) {
        for type_def in list {
            if let Some(name) = type_def.get("name").and_then(|n| n.as_str()) {
                types.insert(name.to_string(), type_def);
            }
        }
    }
    let Some(fields) = types
        .get(query_type_name)
        .and_then(|t| t.get("fields"))
        .and_then(|f| f.as_array())
    else {
        return tasks;
    };
    for field in fields.iter().take(50) {
        let Some(field_name) = field.get("name").and_then(|n| n.as_str()) else {
            continue;
        };
        if field_name.starts_with("__") {
            continue;
        }
        let mut arg_parts = Vec::new();
        let mut carries_string = false;
        let mut usable = true;
        if let Some(args) = field.get("args").and_then(|a| a.as_array()) {
            for arg in args {
                let Some(arg_name) = arg.get("name").and_then(|n| n.as_str()) else {
                    usable = false;
                    break;
                };
                let Some(arg_type) = arg.get("type") else {
                    usable = false;
                    break;
                };
                match graphql_arg_literal(
                    &types,
                    arg_name,
                    arg_type,
                    arg.get("defaultValue"),
                    0,
                ) {
                    Some((literal, is_string)) => {
                        carries_string |= is_string;
                        arg_parts.push(format!("{arg_name}: {literal}"));
                    }
                    None => {
                        usable = false;
                        break;
                    }
                }
            }
        }
        if !usable || !carries_string {
            continue;
        }
        let (return_kind, return_name) = field
            .get("type")
            .map(|t| graphql_unwrap_type(t))
            .unwrap_or_default();
        let selection = if matches!(return_kind.as_str(), "OBJECT" | "INTERFACE") {
            let scalar_fields: Vec<String> = types
                .get(&return_name)
                .and_then(|t| t.get("fields"))
                .and_then(|f| f.as_array())
                .map(|fields| {
                    fields
                        .iter()
                        .filter(|f| {
                            let (kind, _) = f
                                .get("type")
                                .map(|t| graphql_unwrap_type(t))
                                .unwrap_or_default();
                            matches!(kind.as_str(), "SCALAR" | "ENUM")
                        })
                        .filter_map(|f| {
                            f.get("name").and_then(|n| n.as_str()).map(|n| n.to_string())
                        })
                        .take(5)
                        .collect()
                })
                .unwrap_or_default();
            if scalar_fields.is_empty() {
                " { __typename }".to_string()
            } else {
                format!(" {{ {} }}", scalar_fields.join(" "))
            }
        } else {
            String::new()
        };
        let args = if arg_parts.is_empty() {
            String::new()
        } else {
            format!("({})", arg_parts.join(", "))
        };
        let document = format!("query {{ {field_name}{args}{selection} }}");
        let mut envelope = serde_json::Map::new();
        envelope.insert("query".to_string(), Value::String(document));
        envelope.insert(
            "variables".to_string(),
            Value::Object(serde_json::Map::new()),
        );
        let body = BodyKind::GraphQL(Value::Object(envelope));
        for param in target_params_for(endpoint, &Some(body.clone())) {
            tasks.push(CrawlTask {
                param,
                url: endpoint.clone(),
                method: "POST".to_string(),
                body: Some(body.clone()),
                source: "graphql-introspection".to_string(),
            });
        }
    }
    tasks
}

fn crawl_task_signature(task: &CrawlTask) -> String {
    let body_label = task.body.as_ref().map(|b| b.label()).unwrap_or("none");
    format!(
        "{} {} {} {}",
        task.method,
        url_key(&task.url),
        task.param.name,
        body_label
    )
}

/// Run API discovery over the crawled pages and append deduplicated
/// tasks to the crawl outcome.
fn discover_api(scanner: &mut Scanner, cfg: &Config, outcome: &mut CrawlOutcome) {
    let mut stats = ApiDiscoveryStats::default();
    let mut sigs: HashSet<String> = outcome.tasks.iter().map(crawl_task_signature).collect();
    let mut openapi_candidates: Vec<Url> = Vec::new();
    let mut graphql_candidates: Vec<Url> = Vec::new();
    let mut seen_openapi: HashSet<String> = HashSet::new();
    let mut seen_graphql: HashSet<String> = HashSet::new();

    let add_tasks = |tasks: Vec<CrawlTask>,
                         outcome: &mut CrawlOutcome,
                         sigs: &mut HashSet<String>|
     -> usize {
        let mut added = 0;
        for task in tasks {
            if sigs.insert(crawl_task_signature(&task)) {
                outcome.tasks.push(task);
                added += 1;
            }
        }
        added
    };

    // 1) JS bundles and inline scripts from the crawled pages.
    let mut script_urls: Vec<Url> = Vec::new();
    let mut seen_scripts: HashSet<String> = HashSet::new();
    let pages_snapshot = outcome.pages.clone();
    for (page, html) in &pages_snapshot {
        for src in extract_script_srcs(html) {
            if let Some(url) = resolve_asset_url(page, &src) {
                if seen_scripts.insert(url_to_string(&url)) {
                    script_urls.push(url);
                }
            }
        }
        for href in extract_links(html) {
            if let Some(url) = resolve_asset_url(page, &href) {
                let path_lower = url.path.to_ascii_lowercase();
                if path_lower.contains("openapi") || path_lower.contains("swagger") {
                    if seen_openapi.insert(url_to_string(&url)) {
                        openapi_candidates.push(url);
                    }
                } else if path_lower.contains("graphql") {
                    if seen_graphql.insert(url_to_string(&url)) {
                        graphql_candidates.push(url);
                    }
                }
            }
        }
        for code in extract_inline_scripts(html) {
            let found = js_discovery(&code, page, "js-inline");
            stats.js_tasks += add_tasks(found.tasks, outcome, &mut sigs);
            for url in found.openapi_urls {
                if seen_openapi.insert(url_to_string(&url)) {
                    openapi_candidates.push(url);
                }
            }
            for url in found.graphql_urls {
                if seen_graphql.insert(url_to_string(&url)) {
                    graphql_candidates.push(url);
                }
            }
        }
    }
    for script_url in script_urls.iter().take(20) {
        let Ok(mut code) = scanner.fetch_page(script_url) else {
            continue;
        };
        stats.scripts += 1;
        if code.len() > 2_000_000 {
            let mut cut = 2_000_000;
            while !code.is_char_boundary(cut) {
                cut -= 1;
            }
            code.truncate(cut);
        }
        let found = js_discovery(&code, script_url, "js-bundle");
        stats.js_tasks += add_tasks(found.tasks, outcome, &mut sigs);
        for url in found.openapi_urls {
            if seen_openapi.insert(url_to_string(&url)) {
                openapi_candidates.push(url);
            }
        }
        for url in found.graphql_urls {
            if seen_graphql.insert(url_to_string(&url)) {
                graphql_candidates.push(url);
            }
        }
    }

    // 2) OpenAPI JSON: referenced documents plus standard locations.
    for path in [
        "/openapi.json",
        "/swagger.json",
        "/api/openapi.json",
        "/api/swagger.json",
        "/v3/api-docs",
    ] {
        let mut url = cfg.url.clone();
        url.path = path.to_string();
        url.params.clear();
        if seen_openapi.insert(url_to_string(&url)) {
            openapi_candidates.push(url);
        }
    }
    for doc_url in openapi_candidates.iter().take(8) {
        let Ok(text) = scanner.fetch_page(doc_url) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if doc.get("paths").is_none()
            || (doc.get("openapi").is_none() && doc.get("swagger").is_none())
        {
            continue;
        }
        stats.openapi_docs += 1;
        let (tasks, _operations) = openapi_tasks(&doc, doc_url);
        stats.openapi_tasks += add_tasks(tasks, outcome, &mut sigs);
    }

    // 3) GraphQL introspection on referenced plus standard endpoints.
    for path in ["/graphql", "/api/graphql"] {
        let mut url = cfg.url.clone();
        url.path = path.to_string();
        url.params.clear();
        if seen_graphql.insert(url_to_string(&url)) {
            graphql_candidates.push(url);
        }
    }
    for endpoint in graphql_candidates.iter().take(4) {
        let mut envelope = serde_json::Map::new();
        envelope.insert(
            "query".to_string(),
            Value::String(GRAPHQL_INTROSPECTION_QUERY.to_string()),
        );
        envelope.insert(
            "variables".to_string(),
            Value::Object(serde_json::Map::new()),
        );
        let body = Value::Object(envelope).to_string();
        let Ok((resp, _)) = scanner.fetch_parts_m(
            url_to_string(endpoint),
            Some((body, "application/json".to_string())),
            None,
            "POST",
        ) else {
            continue;
        };
        let Ok(response) = serde_json::from_str::<Value>(&resp.body) else {
            continue;
        };
        let tasks = graphql_introspection_tasks(&response, endpoint);
        if response.get("data").and_then(|d| d.get("__schema")).is_some() {
            stats.graphql_endpoints += 1;
        }
        stats.graphql_tasks += add_tasks(tasks, outcome, &mut sigs);
    }

    outcome.api_stats = stats;
}

/// Canary graph (v1.4, multi-identity v1.6): plant a unique marker in
/// each POST text/textarea form field found by the crawl, re-crawl
/// same-origin pages under the base identity and, when supplied, the
/// alternate trigger identity (e.g. admin), and treat every page where
/// a marker resurfaces as a store -> trigger edge tagged with the
/// identity that saw it. Stores always use the base identity; trigger
/// confirmation fetches use the edge's identity. Each edge then gets
/// the second-order benign/true/false/error matrix automatically.
/// Explicit opt-in only: this writes real records.
struct CanaryPlant {
    form: DiscoveredForm,
    field_idx: usize,
    field_name: String,
    marker: String,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum CanaryIdentity {
    Base,
    Trigger,
}

impl CanaryIdentity {
    fn label(&self) -> &'static str {
        match self {
            CanaryIdentity::Base => "base",
            CanaryIdentity::Trigger => "trigger",
        }
    }
}

struct CanaryEdge {
    plant: usize,
    trigger: Url,
    identity: CanaryIdentity,
}

/// Only free-text fields are planted: never password/file/hidden/CSRF,
/// and never email/url/tel/number where a marker would fail validation
/// or mean something else. A missing type attribute defaults to text.
fn is_canary_plantable(name: &str, itype: &str) -> bool {
    matches!(itype, "text" | "textarea" | "") && !is_csrf_field(name)
}

/// Unique, recognizable, quote-free marker per planted field.
fn canary_marker(run_token: &str, idx: usize) -> String {
    format!("shcanary{run_token}f{idx}")
}

/// (form index, field index) store targets: POST forms only (never a
/// GET write), plantable fields only, capped to bound the writes.
fn canary_store_targets(
    forms: &[DiscoveredForm],
    only_param: Option<&str>,
    cap: usize,
) -> Vec<(usize, usize)> {
    let mut targets = Vec::new();
    for (form_idx, form) in forms.iter().enumerate() {
        if form.method != "POST" {
            continue;
        }
        let mut seen_names: HashSet<&str> = HashSet::new();
        for (field_idx, (name, _value, itype)) in form.fields.iter().enumerate() {
            if !is_canary_plantable(name, itype) || !seen_names.insert(name.as_str()) {
                continue;
            }
            if only_param.map_or(false, |only| only != name) {
                continue;
            }
            if targets.len() >= cap {
                return targets;
            }
            targets.push((form_idx, field_idx));
        }
    }
    targets
}

/// Form body for a plant: target field gets the marker/payload, every
/// other field keeps its page value (CSRF/hidden preserved verbatim);
/// empty non-sensitive fields get a plausible default so validation
/// that requires them does not reject the store.
fn build_plant_fields(
    form: &DiscoveredForm,
    field_idx: usize,
    value: &str,
) -> Vec<(String, String)> {
    form.fields
        .iter()
        .enumerate()
        .map(|(idx, (name, original, itype))| {
            let v = if idx == field_idx {
                value.to_string()
            } else if !original.is_empty()
                || matches!(itype.as_str(), "password" | "file" | "hidden")
            {
                original.clone()
            } else {
                default_field_value(name, original, itype)
            };
            (name.clone(), v)
        })
        .collect()
}

/// Store -> trigger edges from a re-crawl. The form's own page is
/// excluded: a marker there is indistinguishable from an immediate
/// re-echo / prefilled value, and the useful signal is resurfacing on
/// another page. Edges are deduplicated per plant + trigger signature.
fn extract_canary_edges(
    plants: &[CanaryPlant],
    pages: &[(Url, String)],
    identity: CanaryIdentity,
) -> Vec<CanaryEdge> {
    let mut edges = Vec::new();
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    for (plant_idx, plant) in plants.iter().enumerate() {
        for (page, body) in pages {
            if url_key(page) == url_key(&plant.form.page) {
                continue;
            }
            if body.contains(&plant.marker)
                && seen.insert((plant_idx, url_key(page)))
            {
                edges.push(CanaryEdge {
                    plant: plant_idx,
                    trigger: page.clone(),
                    identity,
                });
            }
        }
    }
    edges
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum CanaryVerdict {
    Confirmed,
    Possible,
    NoOracle,
    Inconclusive,
}

/// Matrix verdict over per-repeat (benign, true, false) marker presence
/// on the trigger, plus the final error-variant differential.
/// Confirmed needs benign+true present and false absent every repeat;
/// a false marker that resurfaces is literal handling (no oracle);
/// a benign marker that never resurfaces makes the edge inconclusive.
fn canary_matrix_verdict(
    observations: &[(bool, bool, bool)],
    error_diff: bool,
) -> (CanaryVerdict, i32) {
    if observations.is_empty() || !observations.iter().all(|(b, _, _)| *b) {
        return (CanaryVerdict::Inconclusive, 0);
    }
    let true_all = observations.iter().all(|(_, t, _)| *t);
    let false_any = observations.iter().any(|(_, _, f)| *f);
    if true_all && !false_any {
        (CanaryVerdict::Confirmed, if error_diff { 100 } else { 90 })
    } else if false_any {
        (CanaryVerdict::NoOracle, 0)
    } else if error_diff {
        (CanaryVerdict::Possible, 40)
    } else {
        (CanaryVerdict::Inconclusive, 0)
    }
}

impl<'a> Scanner<'a> {
    fn plant_canary(
        &mut self,
        form: &DiscoveredForm,
        field_idx: usize,
        value: &str,
    ) -> Result<Response, String> {
        let body = build_form_body(&build_plant_fields(form, field_idx, value));
        let (resp, _) = self.fetch_parts_m(
            url_to_string(&form.action),
            Some((body, "application/x-www-form-urlencoded".to_string())),
            None,
            "POST",
        )?;
        Ok(resp)
    }

    fn fetch_trigger(
        &mut self,
        url: &Url,
        headers: Option<&[(String, String)]>,
    ) -> Result<Response, String> {
        let (resp, _) = self.fetch_parts_m(url_to_string(url), None, headers, "GET")?;
        Ok(resp)
    }

    fn scan_canary_graph(
        &mut self,
        discovery: &CrawlOutcome,
    ) -> Result<Vec<Finding>, String> {
        const MAX_PLANTS: usize = 20;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let run_token = format!("{}x{}", std::process::id(), secs);
        let all_targets = canary_store_targets(
            &discovery.forms,
            self.cfg.only_param.as_deref(),
            usize::MAX,
        );
        let targets = canary_store_targets(
            &discovery.forms,
            self.cfg.only_param.as_deref(),
            MAX_PLANTS,
        );
        if targets.is_empty() {
            return Ok(vec![Finding {
                param: "canary-graph [no store]".to_string(),
                score: 0,
                evidence: vec![format!(
                    "crawl visited {} pages and {} forms, but found no POST text/textarea field to plant in (GET forms, password/file/hidden/CSRF fields are never planted)",
                    discovery.pages.len(),
                    discovery.forms.len(),
                )],
            }]);
        }

        // 1) Plant one benign marker per store field.
        let mut plants: Vec<CanaryPlant> = Vec::new();
        let mut plant_statuses: Vec<u16> = Vec::new();
        for (idx, (form_idx, field_idx)) in targets.iter().enumerate() {
            let form = discovery.forms[*form_idx].clone();
            let marker = canary_marker(&run_token, idx);
            let resp = self.plant_canary(&form, *field_idx, &marker)?;
            plant_statuses.push(resp.status);
            plants.push(CanaryPlant {
                field_name: form.fields[*field_idx].0.clone(),
                form,
                field_idx: *field_idx,
                marker,
            });
        }

        // 2) Re-crawl same-origin pages under each identity and build
        // store -> trigger edges. The alternate trigger identity (admin)
        // discovers pages the base identity cannot see; the same trigger
        // page under both identities is two edges, because the oracle
        // can differ per identity.
        let cfg: &'a Config = self.cfg;
        let trigger_headers = trigger_identity_headers(cfg);
        let multi_identity = trigger_headers.is_some();
        let mut identities: Vec<(CanaryIdentity, Option<Vec<(String, String)>>)> =
            vec![(CanaryIdentity::Base, None)];
        if let Some(headers) = &trigger_headers {
            identities.push((CanaryIdentity::Trigger, Some(headers.clone())));
        }
        let mut edges: Vec<CanaryEdge> = Vec::new();
        let mut recrawled_pages = 0usize;
        // Same plant + trigger page with a byte-identical body under the
        // alternate identity is the same surface: skip the duplicate
        // confirmation. A different body keeps both edges, because the
        // oracle can differ per identity.
        let mut seen_edge_bodies: std::collections::HashMap<(usize, String), String> =
            std::collections::HashMap::new();
        let mut skipped_duplicate_edges = 0usize;
        for (identity, headers) in &identities {
            let recrawl = crawl_with_headers(self, cfg, headers.as_deref());
            recrawled_pages += recrawl.pages.len();
            for edge in extract_canary_edges(&plants, &recrawl.pages, *identity) {
                let body = recrawl
                    .pages
                    .iter()
                    .find(|(page, _)| url_key(page) == url_key(&edge.trigger))
                    .map(|(_, body)| body.clone())
                    .unwrap_or_default();
                let key = (edge.plant, url_key(&edge.trigger));
                if seen_edge_bodies.get(&key) == Some(&body) {
                    skipped_duplicate_edges += 1;
                    continue;
                }
                seen_edge_bodies.insert(key, body);
                edges.push(edge);
            }
        }
        if edges.is_empty() {
            let mut evidence = vec![format!(
                "planted {} marker(s) in POST form fields, re-crawled {} pages under {} identit{}: no marker resurfaced outside its form page (trigger may need {}, pagination, JS rendering, or the value is not stored)",
                plants.len(),
                recrawled_pages,
                identities.len(),
                if identities.len() == 1 { "y" } else { "ies" },
                if multi_identity { "yet another identity" } else { "another identity (--so-trigger-cookie/header)" },
            )];
            for (plant, status) in plants.iter().zip(&plant_statuses) {
                evidence.push(format!(
                    "store POST {} field '{}' (form on {}): marker {}, store status {}",
                    plant.form.action.path, plant.field_name,
                    plant.form.page.path, plant.marker, status,
                ));
            }
            if all_targets.len() > targets.len() {
                evidence.push(format!(
                    "plant cap reached: {} of {} store fields planted",
                    targets.len(), all_targets.len(),
                ));
            }
            return Ok(vec![Finding {
                param: "canary-graph [no edge]".to_string(),
                score: 0,
                evidence,
            }]);
        }

        // 3) Confirmation matrix per edge. Benign/true/false repeats for
        // every edge run first; error variants are planted last, once,
        // because a stored quote can poison a shared listing page for
        // every later fetch (accumulation).
        struct EdgeResult {
            observations: Vec<(bool, bool, bool)>,
            benign_status: u16,
            evidence: Vec<String>,
            requests: usize,
        }
        let mut results: Vec<EdgeResult> = Vec::new();
        for (edge_idx, edge) in edges.iter().enumerate() {
            let plant = &plants[edge.plant];
            let requests_before = self.requests;
            let mut evidence = vec![format!(
                "edge: store POST {} field '{}' (form on {}, base identity) -> trigger GET {} as {} identity; discovery marker {} resurfaced on the trigger",
                plant.form.action.path, plant.field_name, plant.form.page.path,
                edge.trigger.path, edge.identity.label(), plant.marker,
            )];
            if plant_statuses[edge.plant] >= 400 {
                evidence.push(format!(
                    "discovery store returned status {} (marker still resurfaced)",
                    plant_statuses[edge.plant]
                ));
            }
            let mut observations = Vec::new();
            let mut benign_status = 0u16;
            for repeat in 0..self.cfg.repeats {
                let base = format!("shcanary{run_token}e{edge_idx}r{repeat}");
                let variants = second_order_variants(&base);
                let mut presence = [false; 3];
                for (slot, (label, canary, payload)) in variants.iter().take(3).enumerate() {
                    self.plant_canary(&plant.form, plant.field_idx, payload)?;
                    let trigger = self.fetch_trigger(
                        &edge.trigger,
                        match edge.identity {
                            CanaryIdentity::Base => None,
                            CanaryIdentity::Trigger => trigger_headers.as_deref(),
                        },
                    )?;
                    if *label == "benign" {
                        benign_status = trigger.status;
                    }
                    presence[slot] = trigger.body.contains(canary.as_str());
                }
                observations.push((presence[0], presence[1], presence[2]));
                evidence.push(format!(
                    "repeat {repeat}: benign marker {}, true marker {}, false marker {}",
                    presence[0], presence[1], presence[2],
                ));
            }
            results.push(EdgeResult {
                observations,
                benign_status,
                evidence,
                requests: self.requests - requests_before,
            });
        }
        // Error phase, after every benign/true/false repeat.
        let mut findings = Vec::new();
        for (edge_idx, (edge, mut result)) in edges.iter().zip(results).enumerate() {
            let plant = &plants[edge.plant];
            let requests_before = self.requests;
            let base = format!("shcanary{run_token}e{edge_idx}err");
            let variants = second_order_variants(&base);
            let (_, error_canary, error_payload) = &variants[3];
            self.plant_canary(&plant.form, plant.field_idx, error_payload)?;
            let trigger = self.fetch_trigger(
                &edge.trigger,
                match edge.identity {
                    CanaryIdentity::Base => None,
                    CanaryIdentity::Trigger => trigger_headers.as_deref(),
                },
            )?;
            let error_diff = sql_error(&trigger.body).is_some()
                || trigger.status != result.benign_status;
            result.evidence.push(format!(
                "error variant (planted last): marker {}, trigger status {} vs benign {}, SQL error differential {}",
                trigger.body.contains(error_canary.as_str()),
                trigger.status, result.benign_status, error_diff,
            ));
            let (verdict_kind, score) =
                canary_matrix_verdict(&result.observations, error_diff);
            result.evidence.push(match verdict_kind {
                CanaryVerdict::Confirmed =>
                    "CANARY-GRAPH CONFIRMED second-order: stored true payload keeps the record on the trigger, stored false payload removes it, reproducibly".to_string(),
                CanaryVerdict::Possible =>
                    "canary-graph possible: stored quote breaks the trigger query, but the boolean oracle did not validate".to_string(),
                CanaryVerdict::NoOracle =>
                    "stored data reaches the trigger but no second-order oracle: false payload still returns the record (literal handling)".to_string(),
                CanaryVerdict::Inconclusive =>
                    "canary-graph inconclusive: benign canary did not reliably reach the trigger response".to_string(),
            });
            result.requests += self.requests - requests_before;
            result.evidence.push(format!(
                "requests used for this edge: {}", result.requests
            ));
            findings.push(Finding {
                param: if multi_identity {
                    format!(
                        "canary-graph {} [POST {} -> GET {} as {}]",
                        plant.field_name, plant.form.action.path,
                        edge.trigger.path, edge.identity.label()
                    )
                } else {
                    format!(
                        "canary-graph {} [POST {} -> GET {}]",
                        plant.field_name, plant.form.action.path, edge.trigger.path
                    )
                },
                score,
                evidence: result.evidence,
            });
        }
        let plants_with_edges: HashSet<usize> = edges.iter().map(|e| e.plant).collect();
        findings[0].evidence.push(format!(
            "graph: {} marker(s) planted, {} edge(s) confirmed-tested, {} plant(s) without edge, {} pages re-crawled under {} identit{}",
            plants.len(),
            edges.len(),
            plants.len() - plants_with_edges.len(),
            recrawled_pages,
            identities.len(),
            if identities.len() == 1 { "y" } else { "ies" },
        ));
        if skipped_duplicate_edges > 0 {
            findings[0].evidence.push(format!(
                "identity dedup: {} duplicate edge(s) skipped (identical trigger body under the alternate identity)",
                skipped_duplicate_edges
            ));
        }
        if all_targets.len() > targets.len() {
            findings[0].evidence.push(format!(
                "plant cap reached: {} of {} store fields planted",
                targets.len(), all_targets.len(),
            ));
        }
        Ok(findings)
    }
}

fn verdict(score: i32) -> &'static str {
    match score {
        s if s >= 70 => "LIKELY injectable (reproducible oracle)",
        s if s >= 35 => "POSSIBLE (manual confirmation needed)",
        s if s > 0 => "weak signal only",
        _ => "no signal",
    }
}

fn severity(score: i32) -> &'static str {
    match score {
        s if s >= 70 => "LIKELY",
        s if s >= 35 => "POSSIBLE",
        s if s > 0 => "WEAK",
        _ => "CLEAN",
    }
}

fn score_bar(score: i32) -> String {
    let filled = ((score.clamp(0, 100) as usize) * 10 + 50) / 100;
    format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled))
}

struct Ui {
    color: bool,
    quiet: bool,
    verbose: bool,
    json: bool,
}

impl Ui {
    fn from_cfg(cfg: &Config) -> Self {
        use std::io::IsTerminal;
        let color = match cfg.color {
            Some(c) => c && !cfg.json_output,
            None => std::io::stdout().is_terminal()
                && std::env::var_os("NO_COLOR").is_none()
                && !cfg.json_output,
        };
        Ui { color, quiet: cfg.quiet, verbose: cfg.verbose, json: cfg.json_output }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn severity_painted(&self, score: i32) -> String {
        let label = format!("[{}]", severity(score));
        match score {
            s if s >= 70 => self.paint("1;31", &label),
            s if s >= 35 => self.paint("1;33", &label),
            s if s > 0 => self.paint("36", &label),
            _ => self.paint("32", &label),
        }
    }

    fn header(&self, method: &str, target: &str, mode: &str) {
        if self.json || self.quiet {
            return;
        }
        println!("{}", self.paint("1", "sqlhound 1.7.0 — differential SQLi detection, no extraction"));
        println!("  {:<7} {method} {target}", "target");
        println!("  {:<7} {mode}", "mode");
        println!();
    }

    fn progress(&self, index: usize, total: usize, label: &str) {
        use std::io::IsTerminal;
        if self.json || self.quiet || !std::io::stderr().is_terminal() {
            return;
        }
        eprintln!("  {} [{}/{}] {label}", self.paint("36", "▸"), index, total);
    }

    fn render_finding(&self, f: &Finding) {
        if self.json {
            return;
        }
        if self.quiet && f.score < 35 {
            return;
        }
        println!(
            "{} {}  {} {}/100  {}",
            self.severity_painted(f.score),
            self.paint("1", &f.param),
            score_bar(f.score),
            f.score,
            verdict(f.score),
        );
        if self.quiet || (f.score == 0 && !self.verbose) {
            return;
        }
        let n = f.evidence.len();
        for (i, ev) in f.evidence.iter().enumerate() {
            let branch = if i + 1 == n { "└─" } else { "├─" };
            println!("  {branch} {ev}");
        }
    }

    fn summary(&self, findings: &[Finding], requests: usize, elapsed_ms: u128) {
        if self.json {
            return;
        }
        let likely = findings.iter().filter(|f| f.score >= 70).count();
        let possible = findings.iter().filter(|f| (35..70).contains(&f.score)).count();
        let weak = findings.iter().filter(|f| f.score > 0 && f.score < 35).count();
        let clean = findings.iter().filter(|f| f.score == 0).count();
        println!();
        println!(
            "  {:<7} findings={} likely={} possible={} weak={} clean={} requests={} elapsed={:.1}s",
            "summary", findings.len(), likely, possible, weak, clean, requests,
            elapsed_ms as f64 / 1000.0,
        );
        if likely > 0 {
            let names: Vec<&str> = findings.iter()
                .filter(|f| f.score >= 70)
                .map(|f| f.param.as_str())
                .collect();
            println!("  {:<7} {} {}", "result",
                self.paint("1;31", "LIKELY injectable:"), names.join(", "));
        } else if possible > 0 {
            println!("  {:<7} {}", "result", self.paint("1;33", "POSSIBLE, manual confirmation needed"));
        } else {
            println!("  {:<7} {}", "result", self.paint("32", "no likely injection found"));
        }
    }
}

fn build_json_report(
    command: &str,
    target: &str,
    findings: &[Finding],
    requests: usize,
    elapsed_ms: u128,
) -> Value {
    serde_json::json!({
        "tool": "sqlhound",
        "version": "1.7.0",
        "command": command,
        "target": target,
        "requests": requests,
        "elapsed_ms": elapsed_ms,
        "findings": findings.iter().map(|f| serde_json::json!({
            "param": f.param,
            "score": f.score,
            "severity": severity(f.score),
            "verdict": verdict(f.score),
            "evidence": f.evidence,
        })).collect::<Vec<_>>(),
    })
}

fn main() {
    let started = Instant::now();
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            if e.starts_with("sqlhound 1.7.0") {
                eprintln!("{e}");
            } else {
                eprintln!("error: {e}");
                eprintln!("try 'sqlhound --help'");
            }
            std::process::exit(2);
        }
    };
    let ui = Ui::from_cfg(&cfg);

    let method = match &cfg.body {
        Some(b) => format!("{} {}", cfg.method, b.label()),
        None => cfg.method.clone(),
    };
    let target = format!("{}://{}:{}{}", cfg.url.scheme, cfg.url.host, cfg.url.port, cfg.url.path);

    let params: Vec<TargetParam> = target_params(&cfg).into_iter()
        .filter(|p| cfg.only_param.as_deref().map_or(true, |only| p.matches(only)))
        .collect();
    if params.is_empty() && cfg.orm_relations.is_empty() && cfg.second_order.is_none() && !cfg.crawl {
        eprintln!("error: parameter not found in URL, JSON body, or form body");
        std::process::exit(2);
    }

    let mut scanner = match Scanner::new(&cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    let mut discovery: Option<CrawlOutcome> = if cfg.crawl {
        let mut outcome = crawl(&mut scanner, &cfg);
        if cfg.api_discovery {
            discover_api(&mut scanner, &cfg, &mut outcome);
        }
        Some(outcome)
    } else {
        None
    };
    let crawl_pages = discovery.as_ref().map_or(0, |d| d.pages.len());
    // Canary-graph mode keeps the discovered forms/pages and does not
    // run the classic parameter tasks.
    let crawl_tasks: Vec<CrawlTask> = if cfg.canary_graph {
        Vec::new()
    } else {
        discovery.as_mut().map(|d| std::mem::take(&mut d.tasks)).unwrap_or_default()
    }
    .into_iter()
    .filter(|t| cfg.only_param.as_deref().map_or(true, |only| t.param.matches(only)))
    .collect();
    if cfg.crawl && !cfg.canary_graph && crawl_tasks.is_empty() && cfg.orm_relations.is_empty() && cfg.second_order.is_none() {
        eprintln!("error: crawl found no testable parameters, forms or API endpoints");
        std::process::exit(2);
    }

    let base_tasks = if cfg.crawl { crawl_tasks.len() } else { params.len() };
    let total = base_tasks + cfg.orm_relations.len() + cfg.cross_canaries.len()
        + usize::from(cfg.second_order.is_some());
    let mode = if cfg.canary_graph {
        format!(
            "command={} canary-graph repeats={} delay={}ms crawl_pages={crawl_pages} identities={} (writes markers in POST forms)",
            cfg.command.name(),
            cfg.repeats, cfg.delay_ms,
            if trigger_identity_headers(&cfg).is_some() { "base+trigger" } else { "base" },
        )
    } else {
        format!(
            "command={} tasks={total} repeats={} delay={}ms orm={} timing={}{}",
            cfg.command.name(),
            cfg.repeats,
            cfg.delay_ms,
            if cfg.orm_probes { "on" } else { "off" },
            if cfg.allow_timing { "on" } else { "off" },
            if cfg.api_discovery {
                let stats = discovery.as_ref().map(|d| d.api_stats.clone()).unwrap_or_default();
                format!(
                    " crawl_pages={crawl_pages} api_discovery=on scripts={} js_tasks={} openapi_docs={} openapi_tasks={} graphql_endpoints={} graphql_tasks={}",
                    stats.scripts, stats.js_tasks, stats.openapi_docs,
                    stats.openapi_tasks, stats.graphql_endpoints, stats.graphql_tasks,
                )
            } else if cfg.crawl {
                format!(" crawl_pages={crawl_pages}")
            } else {
                String::new()
            },
        )
    };
    ui.header(&method, &target, &mode);
    let mut findings: Vec<Finding> = Vec::new();
    let mut index = 0usize;
    macro_rules! run_task {
        ($label:expr, $result:expr) => {{
            index += 1;
            ui.progress(index, total, $label);
            match $result {
                Ok(f) => {
                    ui.render_finding(&f);
                    findings.push(f);
                }
                Err(e) => {
                    eprintln!("error: scan failed: {e}");
                    std::process::exit(1);
                }
            }
        }};
    }
    if cfg.canary_graph {
        match scanner.scan_canary_graph(discovery.as_ref().unwrap()) {
            Ok(graph_findings) => {
                for f in graph_findings {
                    ui.render_finding(&f);
                    findings.push(f);
                }
            }
            Err(e) => {
                eprintln!("error: scan failed: {e}");
                std::process::exit(1);
            }
        }
    } else if cfg.crawl {
        for task in &crawl_tasks {
            scanner.set_target(task.url.clone(), task.method.clone(), task.body.clone());
            let label = format!("{} [{} {} via {}]", task.param.label(), task.method, task.url.path, task.source);
            let result = scanner.scan_param(&task.param).map(|mut f| {
                f.param = label.clone();
                f
            });
            run_task!(&label, result);
        }
        scanner.set_target(cfg.url.clone(), cfg.method.clone(), cfg.body.clone());
    } else {
        for param in &params {
            let label = param.label();
            run_task!(&label, scanner.scan_param(param));
        }
    }
    for spec in &cfg.orm_relations {
        let label = format!("{} [relation]", spec.display());
        run_task!(&label, scanner.scan_relation(spec));
    }
    for cross in &cfg.cross_canaries {
        let own = cfg.orm_relations.iter().find(|r| r.path == cross.path).unwrap();
        let label = format!("{} [cross-tenant]", own.display());
        run_task!(&label, scanner.scan_cross_tenant(own, cross));
    }
    if cfg.second_order.is_some() {
        run_task!("second-order [store->trigger]", scanner.scan_second_order());
    }

    let elapsed_ms = started.elapsed().as_millis();
    if ui.json {
        println!("{}", serde_json::to_string_pretty(
            &build_json_report(cfg.command.name(), &format!("{method} {target}"), &findings, scanner.requests, elapsed_ms)
        ).unwrap());
    } else {
        ui.summary(&findings, scanner.requests, elapsed_ms);
    }

    if let Some(out) = &cfg.out {
        let mut report = String::new();
        report.push_str("# sqlhound report

");
        report.push_str(&format!("Target: `{method} {target}`  
Requests: {}

", scanner.requests));
        for f in &findings {
            report.push_str(&format!(
                "## Parameter `{}` — score {} ({})

", f.param, f.score, verdict(f.score)
            ));
            for ev in &f.evidence {
                report.push_str(&format!("- {ev}
"));
            }
            report.push('\n');
        }
        match std::fs::write(out, &report) {
            Ok(()) => {
                if !ui.json && !ui.quiet {
                    println!("  {:<7} {out}", "report");
                }
            }
            Err(e) => eprintln!("error: could not write report: {e}"),
        }
    }

    if findings.iter().any(|f| f.score >= 70) {
        std::process::exit(3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(status: u16, body: &str) -> Fingerprint {
        fingerprint(&Response { status, body: body.to_string(), elapsed_ms: 1 })
    }

    #[test]
    fn parses_http_url_and_params() {
        let u = parse_url("http://127.0.0.1:18080/search?q=hello%20world&sort=createdAt").unwrap();
        assert_eq!(u.scheme, "http");
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 18080);
        assert_eq!(u.params[0], ("q".into(), "hello world".into()));
    }

    #[test]
    fn parses_https_url_default_port() {
        let u = parse_url("https://example.test/api/search").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.port, 443);
        assert!(u.params.is_empty());
    }

    #[test]
    fn json_fields_become_target_params() {
        let body: Value = serde_json::from_str(
            r#"{"q":"books","limit":20,"filter":{"sort":"createdAt"},"items":[{"name":"alpha"}]}"#,
        ).unwrap();
        let params = json_target_params(&body);
        assert_eq!(params.len(), 4);
        assert!(params.iter().any(|p| p.name == "q" && p.value == "books"));
        assert!(params.iter().any(|p| p.name == "filter.sort" && p.leaf == "sort"));
        assert!(params.iter().any(|p| p.name == "items[0].name" && p.value == "alpha"));
        assert!(params.iter().find(|p| p.name == "filter.sort").unwrap().matches("sort"));
        assert!(params.iter().find(|p| p.name == "filter.sort").unwrap().matches("filter.sort"));
    }

    #[test]
    fn json_body_override_and_duplicate_key() {
        let body: Value = serde_json::from_str(r#"{"filter":{"q":"books"},"limit":20}"#).unwrap();
        let path = vec![PathSeg::Key("filter".into()), PathSeg::Key("q".into())];
        let probe = Value::String("probe'".to_string());
        let overridden = build_json_body(&body, Some((&path, &probe)), None);
        let parsed: Value = serde_json::from_str(&overridden).unwrap();
        assert_eq!(parsed["filter"]["q"], "probe'");
        assert_eq!(parsed["limit"], 20);
        let dup = Value::String("__sqlhound_dup__".to_string());
        let duplicated = build_json_body(&body, None, Some((&path[..1], "q", &dup)));
        assert_eq!(duplicated.matches("\"q\"").count(), 2);
        // Duplicate key lands inside the nested parent object.
        assert!(duplicated.contains(r#""filter":{"q":"books","q":"__sqlhound_dup__"}"#));
        // ORM sibling lookup lands next to the nested field.
        let sibling = Value::String("books".to_string());
        let with_sibling = build_json_body(&body, None, Some((&path[..1], "q__exact", &sibling)));
        let parsed: Value = serde_json::from_str(&with_sibling).unwrap();
        assert_eq!(parsed["filter"]["q__exact"], "books");
        assert_eq!(parsed["filter"]["q"], "books");
    }

    #[test]
    fn orm_probe_pairs_cover_dialects() {
        let json_param = TargetParam {
            name: "filter.q".into(),
            leaf: "q".into(),
            value: "books".into(),
            location: Location::Json(vec![PathSeg::Key("filter".into()), PathSeg::Key("q".into())]),
        };
        let pairs = orm_probe_pairs(&json_param);
        assert_eq!(pairs.len(), 6);
        assert!(pairs.iter().any(|p| p.label == "orm/operator-$eq"));
        assert!(pairs.iter().any(|p| p.label == "orm/operator-equals"));
        assert!(pairs.iter().any(|p| p.label == "orm/lookup-__contains"));

        let query_param = TargetParam {
            name: "q".into(),
            leaf: "q".into(),
            value: "books".into(),
            location: Location::Query(0),
        };
        let pairs = orm_probe_pairs(&query_param);
        assert_eq!(pairs.len(), 4);
        match &pairs[0].true_payload {
            ProbePayload::ReplaceKey(key, value) => {
                assert_eq!(key, "q[$eq]");
                assert_eq!(value, "books");
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[test]
    fn relation_spec_and_pairs() {
        let spec = parse_relation_spec("customer.email=alice@example.test").unwrap();
        assert_eq!(spec.display(), "customer.email");
        assert_eq!(spec.value, "alice@example.test");
        assert!(parse_relation_spec("email=alice@example.test").is_err());
        assert!(parse_relation_spec("customer.email=").is_err());

        let json_pairs = relation_probe_pairs(&spec, true);
        assert_eq!(json_pairs.len(), 5);
        match &json_pairs[0].true_payload {
            RelationPayload::JsonFragment(fragment) => {
                assert_eq!(fragment["customer"]["email"]["equals"], "alice@example.test");
            }
            other => panic!("unexpected payload: {other:?}"),
        }
        let query_pairs = relation_probe_pairs(&spec, false);
        assert_eq!(query_pairs.len(), 4);
        match &query_pairs[0].true_payload {
            RelationPayload::ExtraKey(key, value) => {
                assert_eq!(key, "customer__email__exact");
                assert_eq!(value, "alice@example.test");
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[test]
    fn relation_fragment_deep_merge_at_root() {
        let mut body: Value = serde_json::from_str(r#"{"filter":{"status":"paid"}}"#).unwrap();
        let fragment = relation_fragment(
            &["customer".to_string(), "email".to_string()],
            operator_object("equals", "alice@example.test"),
        );
        let root = json_root_mut(&mut body, &["filter".to_string()]);
        deep_merge(root, fragment);
        assert_eq!(body["filter"]["status"], "paid");
        assert_eq!(body["filter"]["customer"]["email"]["equals"], "alice@example.test");
    }

    #[test]
    fn graphql_envelope_and_variable_params() {
        let envelope = build_graphql_envelope(
            "query($q:String,$sort:String){search(q:$q,sort:$sort){id}}",
            Some(r#"{"q":"books","filter":{"sort":"createdAt"}}"#),
            Some("Search"),
        ).unwrap();
        assert!(is_graphql_envelope(&envelope));
        assert_eq!(envelope["operationName"], "Search");
        let params = graphql_target_params(&envelope);
        assert_eq!(params.len(), 2);
        assert!(params.iter().any(|p| p.name == "variables.q" && p.leaf == "q"));
        assert!(params.iter().any(|p| p.name == "variables.filter.sort" && p.leaf == "sort"));
        assert!(!params.iter().any(|p| p.leaf == "query" || p.leaf == "operationName"));
        assert!(build_graphql_envelope("search", None, None).is_err());
        assert!(build_graphql_envelope("{search{id}}", Some("[1]"), None).is_err());
        // A plain JSON body with a query field is not a GraphQL envelope.
        let plain: Value = serde_json::from_str(r#"{"query":"books"}"#).unwrap();
        assert!(!is_graphql_envelope(&plain));
    }

    #[test]
    fn raw_graphql_request_is_detected() {
        let raw = "POST /graphql HTTP/1.1\nHost: 127.0.0.1:18080\nContent-Type: application/json\n\n{\"query\":\"query($q:String){search(q:$q){id}}\",\"variables\":{\"q\":\"books\"}}";
        let parsed = parse_raw_request(raw, None).unwrap();
        assert!(matches!(parsed.body, Some(BodyKind::GraphQL(_))));
    }

    #[test]
    fn cross_canary_validation_and_tenant_b_headers() {
        let own = parse_relation_spec("customer.email=alice@example.test").unwrap();
        let cross = parse_relation_spec("customer.email=bob@example.test").unwrap();
        assert!(validate_cross_canaries(&[own.clone()], &[cross.clone()]).is_ok());
        assert!(validate_cross_canaries(&[], &[cross.clone()]).is_err());
        assert!(validate_cross_canaries(&[own.clone()], &[own.clone()]).is_err());

        let cfg = Config {
            url: Url { scheme: "http".into(), host: "127.0.0.1".into(), port: 18080, path: "/".into(), params: vec![] },
            method: "POST".into(),
            body: None,
            headers: vec![
                ("Cookie".into(), "session=tenant-a".into()),
                ("Authorization".into(), "Bearer a".into()),
                ("X-Trace".into(), "1".into()),
            ],
            cookies: vec![],
            insecure: false,
            only_param: None,
            authorized: false,
            orm_probes: false,
            orm_relations: vec![own],
            orm_relation_root: vec![],
            cross_canaries: vec![cross],
            tenant_b_headers: vec![("Authorization".into(), "Bearer b".into())],
            tenant_b_cookies: vec!["session=tenant-b".into()],
            second_order: None,
            allow_timing: false,
            delay_ms: 0,
            repeats: 2,
            out: None,
            json_output: false,
            quiet: false,
            verbose: false,
            color: None,
            crawl: false,
            crawl_depth: 2,
            crawl_max_pages: 50,
            canary_graph: false,
            api_discovery: false,
            trigger_headers: vec![],
            trigger_cookies: vec![],
            command: CommandKind::Legacy,
        };
        let headers = tenant_b_identity_headers(&cfg).unwrap();
        assert!(headers.iter().any(|(k, v)| k == "Cookie" && v == "session=tenant-b"));
        assert!(headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer b"));
        assert!(headers.iter().any(|(k, _)| k == "X-Trace"));
        assert!(!headers.iter().any(|(_, v)| v.contains("tenant-a")));
    }

    #[test]
    fn trigger_identity_strips_base_credentials() {
        let mut cfg = Config {
            url: Url { scheme: "http".into(), host: "127.0.0.1".into(), port: 18080, path: "/".into(), params: vec![] },
            method: "GET".into(),
            body: None,
            headers: vec![
                ("Cookie".into(), "session=user".into()),
                ("Authorization".into(), "Bearer user".into()),
                ("X-Trace".into(), "1".into()),
            ],
            cookies: vec![],
            insecure: false,
            only_param: None,
            authorized: false,
            orm_probes: false,
            orm_relations: vec![],
            orm_relation_root: vec![],
            cross_canaries: vec![],
            tenant_b_headers: vec![],
            tenant_b_cookies: vec![],
            second_order: None,
            allow_timing: false,
            delay_ms: 0,
            repeats: 2,
            out: None,
            json_output: false,
            quiet: false,
            verbose: false,
            color: None,
            crawl: true,
            crawl_depth: 2,
            crawl_max_pages: 50,
            canary_graph: true,
            api_discovery: false,
            trigger_headers: vec![],
            trigger_cookies: vec![],
            command: CommandKind::Legacy,
        };
        // No trigger identity supplied: single-identity graph.
        assert!(trigger_identity_headers(&cfg).is_none());
        cfg.trigger_cookies = vec!["session=admin".into()];
        let headers = trigger_identity_headers(&cfg).unwrap();
        assert!(headers.iter().any(|(k, v)| k == "Cookie" && v == "session=admin"));
        assert!(headers.iter().any(|(k, v)| k == "X-Trace" && v == "1"));
        // Base credentials are stripped, never mixed into the admin identity.
        assert!(!headers.iter().any(|(_, v)| v.contains("session=user")));
        assert!(!headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")));
        // An explicit trigger Authorization replaces the base one.
        cfg.trigger_headers = vec![("Authorization".into(), "Bearer admin".into())];
        let headers = trigger_identity_headers(&cfg).unwrap();
        assert!(headers.iter().any(|(k, v)| k == "Authorization" && v == "Bearer admin"));
        assert!(!headers.iter().any(|(_, v)| v.contains("Bearer user")));
    }

    #[test]
    fn second_order_variants_and_templates() {
        let variants = second_order_variants("sh123");
        assert_eq!(variants.len(), 4);
        assert_eq!(variants[0].1, "sh123a");
        assert_eq!(variants[1].2, "sh123b' AND '1'='1");
        assert_eq!(variants[2].2, "sh123c' AND '1'='2");
        assert_eq!(variants[3].2, "sh123d'");
        // Distinct canary per variant so triggers stay scoped.
        let canaries: std::collections::HashSet<&String> =
            variants.iter().map(|(_, c, _)| c).collect();
        assert_eq!(canaries.len(), 4);
        assert!(validate_second_order_templates(
            "POST /x HTTP/1.1\nHost: h\n\n{\"name\":\"{{payload}}\"}",
            "GET /y?owner={{canary}} HTTP/1.1\nHost: h\n\n",
        ).is_ok());
        assert!(validate_second_order_templates("POST /x", "GET /y?owner={{canary}}").is_err());
        assert!(validate_second_order_templates("{{payload}}", "GET /y").is_err());
    }

    #[test]
    fn form_body_roundtrip() {
        let params = parse_form_body("q=hello%20world&sort=createdAt&empty=");
        assert_eq!(params[0], ("q".into(), "hello world".into()));
        assert_eq!(params[2], ("empty".into(), "".into()));
        assert_eq!(build_form_body(&params), "q=hello%20world&sort=createdAt&empty=");
    }

    #[test]
    fn similarity_detects_order_change() {
        let a = fp(200, r#"{"results":[{"id":1},{"id":2},{"id":3}]}"#);
        let b = fp(200, r#"{"results":[{"id":3},{"id":2},{"id":1}]}"#);
        assert!(similarity(&a, &a) > 0.99);
        assert!(similarity(&a, &b) < 0.85);
    }

    #[test]
    fn similarity_detects_empty_result() {
        let a = fp(200, r#"{"count":3,"results":["alpha","beta","gamma"]}"#);
        let b = fp(200, r#"{"count":0,"results":[]}"#);
        assert!(similarity(&a, &b) <= 0.70);
    }

    #[test]
    fn parses_raw_request_with_cookies_and_json() {
        let raw = "POST /api/private-search?tenant=acme HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nContent-Type: application/json\r\nContent-Length: 13\r\nCookie: session=lab-session\r\nAuthorization: Bearer test\r\n\r\n{\"q\":\"books\"}";
        let parsed = parse_raw_request(raw, None).unwrap();
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.url.scheme, "http");
        assert_eq!(parsed.url.host, "127.0.0.1");
        assert_eq!(parsed.url.port, 18080);
        assert_eq!(parsed.url.path, "/api/private-search");
        assert_eq!(parsed.url.params[0], ("tenant".into(), "acme".into()));
        assert!(parsed.headers.iter().any(|(k, v)| k == "Cookie" && v == "session=lab-session"));
        assert!(parsed.headers.iter().any(|(k, _)| k == "Authorization"));
        assert!(!parsed.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length")));
        assert!(matches!(parsed.body, Some(BodyKind::Json(_))));
    }

    #[test]
    fn raw_request_defaults_https_and_parses_form() {
        let raw = "PUT /api/search HTTP/1.1\nHost: example.test\nContent-Type: application/x-www-form-urlencoded\n\nq=books&sort=createdAt";
        let parsed = parse_raw_request(raw, None).unwrap();
        assert_eq!(parsed.method, "PUT");
        assert_eq!(parsed.url.scheme, "https");
        assert_eq!(parsed.url.port, 443);
        match parsed.body {
            Some(BodyKind::Form(params)) => assert_eq!(params[0], ("q".into(), "books".into())),
            _ => panic!("unexpected body"),
        }
        assert!(parse_raw_request("GET /x HTTP/1.1\n\n", None).is_err());
    }

    #[test]
    fn cookies_merge_with_imported_cookie_header() {
        let mut headers = vec![
            ("Cookie".to_string(), "session=abc".to_string()),
            ("X-Test".to_string(), "1".to_string()),
        ];
        merge_cookies(&mut headers, &["tenant=acme".to_string()]);
        let cookie = headers.iter().find(|(k, _)| k == "Cookie").unwrap();
        assert_eq!(cookie.1, "session=abc; tenant=acme");
        assert_eq!(headers.iter().filter(|(k, _)| k == "Cookie").count(), 1);
    }

    #[test]
    fn cluster_similarity_masks_volatile_tokens() {
        let a = fp(200, r#"{"count":3,"results":["alpha","beta"],"ts":1765000137,"request_id":"9e3779b97f4a7c15","banner":"alpha"}"#);
        let b = fp(200, r#"{"count":3,"results":["alpha","beta"],"ts":1765000274,"request_id":"3c6ef372fe94f82b","banner":"beta"}"#);
        assert!(similarity(&a, &b) < 0.85, "raw sim {}", similarity(&a, &b));
        assert!(similarity_cluster(&a, &b) >= 0.85, "cluster sim {}", similarity_cluster(&a, &b));
        // Order oracle still uses raw tokens: ids are not masked there.
        let c = fp(200, r#"{"results":[{"id":1},{"id":2},{"id":3}]}"#);
        let d = fp(200, r#"{"results":[{"id":3},{"id":2},{"id":1}]}"#);
        assert!(similarity(&c, &d) < 0.85);
        assert_eq!(nearest_baseline_sim(&[a.clone(), b.clone()], &b), 1.0);
    }

    #[test]
    fn timing_stats_and_verdict() {
        let slow = vec![2010, 1995, 2025, 2005];
        let fast = vec![12, 9, 15, 11];
        let stats = timing_stats(&slow);
        assert_eq!(stats.median, 2010);
        assert_eq!(stats.min, 1995);
        let (confirmed, delta, z) = timing_verdict(&slow, &fast);
        assert!(confirmed);
        assert!(delta >= 1000 && z >= 4.0);
        // Overlapping jittery samples must not confirm.
        let jittery_slow = vec![2100, 300, 1900];
        let jittery_fast = vec![250, 1800, 400];
        assert!(!timing_verdict(&jittery_slow, &jittery_fast).0);
        // No delta, no confirm.
        assert!(!timing_verdict(&fast, &fast).0);
    }

    #[test]
    fn ui_score_bar_severity_and_json_report() {
        assert_eq!(score_bar(0), "░░░░░░░░░░");
        assert_eq!(score_bar(100), "██████████");
        assert_eq!(score_bar(50), "█████░░░░░");
        assert_eq!(severity(100), "LIKELY");
        assert_eq!(severity(40), "POSSIBLE");
        assert_eq!(severity(10), "WEAK");
        assert_eq!(severity(0), "CLEAN");
        let ui = Ui { color: false, quiet: false, verbose: false, json: false };
        assert_eq!(ui.paint("1;31", "x"), "x");
        let findings = vec![Finding {
            param: "q [query]".into(),
            score: 100,
            evidence: vec!["boolean/string oracle".into()],
        }];
        let report = build_json_report("scan", "GET http://127.0.0.1/search", &findings, 12, 34);
        assert_eq!(report["tool"], "sqlhound");
        assert_eq!(report["findings"][0]["severity"], "LIKELY");
        assert_eq!(report["findings"][0]["score"], 100);
        assert_eq!(report["requests"], 12);
    }

    #[test]
    fn crawler_parses_links_forms_and_resolves_urls() {
        let html = r#"<a href="/catalog">c</a><a href='https://example.com/x?q=1'>e</a>
            <form action="/search" method="post">
              <input type="hidden" name="csrf_token" value="tok">
              <input type="text" name="q" value="books">
              <input type="password" name="password">
            </form>
            <form method="get"><input name="sort"></form>"#;
        assert_eq!(extract_links(html), vec!["/catalog", "https://example.com/x?q=1"]);
        let forms = parse_forms(html);
        assert_eq!(forms.len(), 2);
        assert_eq!(forms[0].method, "POST");
        assert_eq!(forms[0].action, "/search");
        assert_eq!(forms[0].fields.len(), 3);
        assert!(is_csrf_field("csrf_token"));
        assert!(!is_testable_input("password"));
        assert!(is_testable_input("search"));
        assert_eq!(default_field_value("user_id", "", "text"), "1");
        let base = parse_url("http://127.0.0.1:18080/catalog/page").unwrap();
        assert_eq!(resolve_url(&base, "/search?q=books").unwrap().path, "/search");
        assert_eq!(resolve_url(&base, "other").unwrap().path, "/catalog/other");
        assert!(resolve_url(&base, "https://example.com/x").is_none());
        assert!(resolve_url(&base, "mailto:a@example.test").is_none());
        assert!(resolve_url(&base, "/style.css").is_none());
        assert!(resolve_url(&base, "#frag").is_none());
    }

    #[test]
    fn adaptive_context_inference_and_confidence() {
        assert_eq!(infer_context("sort", "createdAt", false).0, SqlContext::Identifier);
        assert_eq!(infer_context("id", "42", false).0, SqlContext::Numeric);
        assert_eq!(infer_context("q", "books", true).0, SqlContext::Str);
        assert!(infer_context("q", "books", true).1 > infer_context("q", "books", false).1);
        assert!(oracle_confirmed(1.0, 0.16));
        assert!(oracle_confirmed(0.97, 0.80));
        assert!(!oracle_confirmed(1.0, 0.99));
        assert!(!oracle_confirmed(0.80, 0.10));
        assert!(oracle_confidence(1.0, 0.1, 2) > oracle_confidence(0.9, 0.65, 2));
        assert!(oracle_confidence(1.0, 0.1, 3) >= oracle_confidence(1.0, 0.1, 2));
    }

    #[test]
    fn canary_markers_targets_and_plant_fields() {
        let a = canary_marker("123x456", 0);
        let b = canary_marker("123x456", 1);
        assert!(a.starts_with("shcanary") && b.starts_with("shcanary"));
        assert_ne!(a, b);
        assert!(!a.contains('\'') && !a.contains('"'));

        let form = |method: &str, fields: Vec<(&str, &str, &str)>| DiscoveredForm {
            page: parse_url("http://127.0.0.1:18080/profile").unwrap(),
            action: parse_url("http://127.0.0.1:18080/profile").unwrap(),
            method: method.into(),
            fields: fields.into_iter()
                .map(|(n, v, t)| (n.into(), v.into(), t.into())).collect(),
        };
        let forms = vec![
            form("POST", vec![
                ("csrf_token", "tok", "hidden"),
                ("name", "", "text"),
                ("bio", "", "textarea"),
                ("password", "", "password"),
                ("avatar", "", "file"),
                ("email", "", "email"),
                ("name", "", "text"),
            ]),
            // GET forms are never planted (no GET writes).
            form("GET", vec![("q", "books", "text")]),
        ];
        assert_eq!(canary_store_targets(&forms, None, 20), vec![(0, 1), (0, 2)]);
        assert_eq!(canary_store_targets(&forms, Some("bio"), 20), vec![(0, 2)]);
        assert_eq!(canary_store_targets(&forms, None, 1).len(), 1);
        assert!(!is_canary_plantable("csrf_token", "text"));
        assert!(!is_canary_plantable("x", "hidden"));

        let planted = build_plant_fields(&forms[0], 1, &a);
        assert_eq!(planted[0], ("csrf_token".into(), "tok".into()));
        assert_eq!(planted[1], ("name".into(), a.clone()));
        assert_eq!(planted[3].1, ""); // password left empty
    }

    #[test]
    fn canary_edges_exclude_source_page_and_dedup() {
        let form = DiscoveredForm {
            page: parse_url("http://127.0.0.1:18080/profile").unwrap(),
            action: parse_url("http://127.0.0.1:18080/profile").unwrap(),
            method: "POST".into(),
            fields: vec![("name".into(), "".into(), "text".into())],
        };
        let plants = vec![CanaryPlant {
            form,
            field_idx: 0,
            field_name: "name".into(),
            marker: "shcanarytestf0".into(),
        }];
        let page = |path: &str, body: &str| {
            (parse_url(&format!("http://127.0.0.1:18080{path}")).unwrap(), body.to_string())
        };
        let pages = vec![
            // Immediate re-echo on the form page: not an edge.
            page("/profile", "hello shcanarytestf0"),
            page("/admin/report-page", "rows: shcanarytestf0"),
            // Same trigger signature again: deduplicated.
            page("/admin/report-page", "rows: shcanarytestf0"),
            page("/catalog", "nothing here"),
        ];
        let edges = extract_canary_edges(&plants, &pages, CanaryIdentity::Base);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].trigger.path, "/admin/report-page");
        assert_eq!(edges[0].identity, CanaryIdentity::Base);
        assert!(extract_canary_edges(&plants, &pages[..1], CanaryIdentity::Base).is_empty());
        // The same trigger page under the alternate identity is a second
        // edge: the oracle can differ per identity.
        let admin_pages = vec![page("/admin/private-report-page", "rows: shcanarytestf0")];
        let admin_edges =
            extract_canary_edges(&plants, &admin_pages, CanaryIdentity::Trigger);
        assert_eq!(admin_edges.len(), 1);
        assert_eq!(admin_edges[0].identity, CanaryIdentity::Trigger);
        assert_eq!(admin_edges[0].identity.label(), "trigger");
    }

    #[test]
    fn canary_matrix_verdicts() {
        // Confirmed, with and without the error differential.
        assert_eq!(
            canary_matrix_verdict(&[(true, true, false), (true, true, false)], true),
            (CanaryVerdict::Confirmed, 100)
        );
        assert_eq!(
            canary_matrix_verdict(&[(true, true, false)], false),
            (CanaryVerdict::Confirmed, 90)
        );
        // Everything resurfaces literally: no oracle.
        assert_eq!(
            canary_matrix_verdict(&[(true, true, true), (true, true, true)], false),
            (CanaryVerdict::NoOracle, 0)
        );
        // Benign never reaches the trigger: inconclusive.
        assert_eq!(
            canary_matrix_verdict(&[(false, false, false)], true),
            (CanaryVerdict::Inconclusive, 0)
        );
        assert_eq!(canary_matrix_verdict(&[], true), (CanaryVerdict::Inconclusive, 0));
        // Quote breaks the trigger but boolean oracle unvalidated.
        assert_eq!(
            canary_matrix_verdict(&[(true, false, false)], true),
            (CanaryVerdict::Possible, 40)
        );
        // One repeat where false resurfaces kills confirmation.
        assert_eq!(
            canary_matrix_verdict(&[(true, true, false), (true, true, true)], true).0,
            CanaryVerdict::NoOracle
        );
    }

    #[test]
    fn graphql_inline_args_are_parsed_and_replaced() {
        let query = r#"query Search($q: String = "ignored") {
            search(q: "books", filter: { sort: "createdAt" }, ids: ["a", "b"]) { id }
            invoices(sort: $sort) { id }
            safe(q: "x") @include(if: true) { value }
        }"#;
        let params = graphql_inline_params(query);
        let names: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["search.q", "search.filter.sort", "search.ids[0]", "search.ids[1]", "safe.q"]
        );
        assert_eq!(params[0].value, "books");
        assert_eq!(params[0].leaf, "q");
        // Variable defaults and directive args are not field arguments.
        assert!(!params.iter().any(|p| p.value == "ignored"));
        let Location::GraphQLInline(start, end) = params[0].location else {
            panic!("unexpected location");
        };
        let mutated = replace_graphql_inline(query, start, end, "books' AND '1'='2");
        assert!(mutated.contains(r#"search(q: "books' AND '1'='2""#));
        // Envelope without variables still exposes inline params.
        let envelope: Value = serde_json::from_str(
            r#"{"query":"{ search(q: \"books\") { id } }"}"#,
        ).unwrap();
        assert!(is_graphql_envelope(&envelope));
        let params = graphql_target_params(&envelope);
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].name, "search.q");
    }

    #[test]
    fn js_discovery_mines_bundles_and_inline_scripts() {
        let html = r#"<script src="/assets/app.js"></script>
            <script>fetch('/api/inline-search?q=books')</script>"#;
        assert_eq!(extract_script_srcs(html), vec!["/assets/app.js"]);
        assert_eq!(extract_inline_scripts(html).len(), 1);
        let base = parse_url("http://127.0.0.1:18080/").unwrap();
        assert!(resolve_asset_url(&base, "/assets/app.js").is_some());
        assert!(resolve_url(&base, "/assets/app.js").is_none());

        let bundle = r#"
            const API_BASE = '/api';
            const GRAPHQL_ENDPOINT = '/graphql';
            const OPENAPI_URL = '/openapi.json';
            fetch(`${API_BASE}/search?q=${encodeURIComponent(q)}`);
            axios.get('/api/invoices?sort=createdAt');
            fetch('/api/nested-search', { method: 'POST',
              body: JSON.stringify({ filter: { q: 'books' } }) });
            fetch('https://example.com/api/search?q=books');
            const route = '/catalog';
        "#;
        let found = js_discovery(bundle, &base, "js-bundle");
        assert_eq!(found.graphql_urls.len(), 1);
        assert_eq!(found.graphql_urls[0].path, "/graphql");
        assert_eq!(found.openapi_urls.len(), 1);
        assert_eq!(found.openapi_urls[0].path, "/openapi.json");
        let labels: Vec<String> = found.tasks.iter()
            .map(|t| format!("{} {} {}", t.method, t.url.path, t.param.name))
            .collect();
        assert!(labels.contains(&"GET /api/search q".to_string()), "{labels:?}");
        assert!(labels.contains(&"GET /api/invoices sort".to_string()), "{labels:?}");
        assert!(labels.contains(&"POST /api/nested-search filter.q".to_string()), "{labels:?}");
        assert_eq!(found.tasks.len(), 3);
        let search = found.tasks.iter().find(|t| t.url.path == "/api/search").unwrap();
        assert_eq!(search.param.value, "books");
        assert_eq!(search.source, "js-bundle");
    }

    #[test]
    fn openapi_tasks_cover_query_path_and_json_body() {
        let doc: Value = serde_json::from_str(r##"{
            "openapi": "3.0.0",
            "servers": [{"url": "/api"}],
            "paths": {
                "/items/{id}": {"get": {
                    "parameters": [
                        {"name": "id", "in": "path", "schema": {"type": "integer"}},
                        {"name": "q", "in": "query", "schema": {"type": "string", "example": "books"}}
                    ],
                    "responses": {"200": {"description": "ok"}}
                }},
                "/nested-search": {"post": {
                    "requestBody": {"content": {"application/json": {"schema": {
                        "$ref": "#/components/schemas/SearchBody"
                    }}}},
                    "responses": {"200": {"description": "ok"}}
                }},
                "/items/{id}/delete": {"delete": {
                    "parameters": [
                        {"name": "q", "in": "query", "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "ok"}}
                }}
            },
            "components": {"schemas": {"SearchBody": {
                "type": "object",
                "properties": {"filter": {"type": "object", "properties": {
                    "q": {"type": "string", "example": "books"}
                }}}
            }}}
        }"##).unwrap();
        let doc_url = parse_url("http://127.0.0.1:18080/openapi.json").unwrap();
        let (tasks, operations) = openapi_tasks(&doc, &doc_url);
        assert_eq!(operations, 2); // DELETE is never probed
        let labels: Vec<String> = tasks.iter()
            .map(|t| format!("{} {} {}", t.method, t.url.path, t.param.name))
            .collect();
        assert!(labels.contains(&"GET /api/items/1 q".to_string()), "{labels:?}");
        assert!(labels.contains(&"POST /api/nested-search filter.q".to_string()), "{labels:?}");
        assert!(tasks.iter().all(|t| t.source == "openapi"));
    }

    #[test]
    fn graphql_introspection_generates_inline_query_tasks() {
        let response: Value = serde_json::from_str(r#"{"data": {"__schema": {
            "queryType": {"name": "Query"},
            "types": [
                {"name": "Query", "kind": "OBJECT", "fields": [
                    {"name": "search",
                     "args": [{"name": "q", "defaultValue": null,
                               "type": {"kind": "SCALAR", "name": "String", "ofType": null}}],
                     "type": {"kind": "OBJECT", "name": "SearchResult", "ofType": null}},
                    {"name": "count",
                     "args": [{"name": "limit", "defaultValue": null,
                               "type": {"kind": "SCALAR", "name": "Int", "ofType": null}}],
                     "type": {"kind": "SCALAR", "name": "Int", "ofType": null}}
                ]},
                {"name": "SearchResult", "kind": "OBJECT", "fields": [
                    {"name": "id", "args": [],
                     "type": {"kind": "SCALAR", "name": "ID", "ofType": null}},
                    {"name": "title", "args": [],
                     "type": {"kind": "SCALAR", "name": "String", "ofType": null}}
                ]}
            ]
        }}}"#).unwrap();
        let endpoint = parse_url("http://127.0.0.1:18080/graphql").unwrap();
        let tasks = graphql_introspection_tasks(&response, &endpoint);
        // Only the string-carrying field becomes a task; Int-only is skipped.
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].param.name, "search.q");
        assert_eq!(tasks[0].param.value, "books");
        assert_eq!(tasks[0].source, "graphql-introspection");
        match &tasks[0].body {
            Some(BodyKind::GraphQL(envelope)) => {
                assert_eq!(
                    envelope["query"],
                    r#"query { search(q: "books") { id title } }"#
                );
            }
            _ => panic!("unexpected body"),
        }
        // Introspection disabled / error payload: no tasks, no panic.
        let denied: Value = serde_json::from_str(
            r#"{"errors": [{"message": "introspection disabled"}]}"#,
        ).unwrap();
        assert!(graphql_introspection_tasks(&denied, &endpoint).is_empty());
    }

    #[test]
    fn cli_subcommands_aliases_and_flag_equals() {
        let run = |args: Vec<&str>| {
            preprocess_cli_args(args.into_iter().map(|s| s.to_string()).collect()).unwrap()
        };
        match run(vec!["scan", "http://127.0.0.1/search?q=books", "--delay=1"]) {
            CliAction::Run(command, args) => {
                assert_eq!(command, CommandKind::Scan);
                assert_eq!(args, vec!["http://127.0.0.1/search?q=books", "--delay", "1"]);
            }
            CliAction::Print(_) => panic!("expected run"),
        }
        // Global boolean flags may precede the subcommand.
        match run(vec!["--json", "discover", "http://127.0.0.1/"]) {
            CliAction::Run(command, args) => {
                assert_eq!(command, CommandKind::Discover);
                assert_eq!(args, vec!["--json", "http://127.0.0.1/"]);
            }
            CliAction::Print(_) => panic!("expected run"),
        }
        match run(vec!["api", "http://127.0.0.1/"]) {
            CliAction::Run(command, _) => assert_eq!(command, CommandKind::Discover),
            CliAction::Print(_) => panic!("expected run"),
        }
        match run(vec!["--url", "http://127.0.0.1/search?q=books"]) {
            CliAction::Run(command, _) => assert_eq!(command, CommandKind::Legacy),
            CliAction::Print(_) => panic!("expected run"),
        }
        // Boolean flag with a value is a usage error.
        assert!(preprocess_cli_args(vec!["scan".into(), "--json=true".into()]).is_err());
        // Unknown command suggests the closest one.
        let err = preprocess_cli_args(vec!["scn".into()]).err().unwrap();
        assert!(err.contains("did you mean 'scan'"), "{err}");
    }

    #[test]
    fn cli_help_version_and_completions() {
        match preprocess_cli_args(vec!["help".into(), "canary".into()]).unwrap() {
            CliAction::Print(text) => {
                assert!(text.contains("sqlhound canary"));
                assert!(text.contains("--trigger-cookie"));
            }
            CliAction::Run(_, _) => panic!("expected print"),
        }
        match preprocess_cli_args(vec!["version".into()]).unwrap() {
            CliAction::Print(text) => assert_eq!(text, "sqlhound 1.7.0"),
            CliAction::Run(_, _) => panic!("expected print"),
        }
        for shell in ["bash", "zsh", "fish"] {
            let text = shell_completions(shell).unwrap();
            assert!(text.contains("sqlhound"), "{shell}");
            assert!(text.contains("discover"), "{shell}");
        }
        assert!(shell_completions("powershell").is_err());
        assert!(command_usage(CommandKind::SecondOrder).contains("--store"));
        assert!(usage().contains("COMMANDS:"));
    }

    #[test]
    fn median_works() {
        assert_eq!(median(vec![10, 30, 20]), 20);
    }
}
