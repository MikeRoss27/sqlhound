//! Help texts, shell completions and argument preprocessing.

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum CommandKind {
    Legacy,
    Scan,
    Crawl,
    Discover,
    Canary,
    SecondOrder,
}

impl CommandKind {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            CommandKind::Legacy => "legacy",
            CommandKind::Scan => "scan",
            CommandKind::Crawl => "crawl",
            CommandKind::Discover => "discover",
            CommandKind::Canary => "canary",
            CommandKind::SecondOrder => "second-order",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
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

pub(crate) const CLI_COMMANDS: &[&str] = &[
    "scan",
    "crawl",
    "discover",
    "canary",
    "second-order",
    "help",
    "version",
    "completions",
];

pub(crate) const CLI_VALUE_FLAGS: &[&str] = &[
    "--url",
    "-u",
    "--json-body",
    "--data-json",
    "--form-body",
    "--data-form",
    "--data-multipart",
    "--data-xml",
    "--graphql-query",
    "--gql-query",
    "--graphql-variables",
    "--graphql-operation-name",
    "--header",
    "-H",
    "--cookie",
    "-b",
    "--request-file",
    "--scheme",
    "--param",
    "--orm-relation",
    "--orm-relation-root",
    "--orm-cross-canary",
    "--tenant-b-cookie",
    "--tenant-b-header",
    "--so-store-file",
    "--store",
    "--so-trigger-file",
    "--trigger",
    "--so-wait-ms",
    "--so-poll",
    "--so-trigger-cookie",
    "--trigger-cookie",
    "--so-trigger-header",
    "--trigger-header",
    "--delay-ms",
    "--threads",
    "--delay",
    "--repeats",
    "--out",
    "-o",
    "--crawl-depth",
    "--depth",
    "--crawl-max-pages",
    "--max-pages",
];

pub(crate) const CLI_BOOLEAN_FLAGS: &[&str] = &[
    "--help",
    "-h",
    "--version",
    "-V",
    "--insecure",
    "--authorized",
    "--orm-probes",
    "--header-probes",
    "--proxy",
    "--login-url",
    "--session-file",
    "--app-model",
    "--tamper",
    "--oob-listen",
    "--render-cmd",
    "--oob-host",
    "--login-data",
    "--allow-timing",
    "--deep",
    "--profile",
    "--identity",
    "--ai-probes",
    "--waf-probe",
    "--variants",
    "--auth-probes",
    "--so-id",
    "--budget",
    "--json",
    "--quiet",
    "-q",
    "--verbose",
    "-v",
    "--crawl",
    "--canary-graph",
    "--api-discovery",
    "--color",
    "--no-color",
];

pub(crate) const BANNER: &str = r#"███████╗ ██████╗ ██╗     ██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗
██╔════╝██╔═══██╗██║     ██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗
███████╗██║   ██║██║     ███████║██║   ██║██║   ██║██╔██╗ ██║██║  ██║
╚════██║██║▄▄ ██║██║     ██╔══██║██║   ██║██║   ██║██║╚██╗██║██║  ██║
███████║╚██████╔╝███████╗██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝
╚══════╝ ╚══▀▀═╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝
  sqlhound 1.30.0 · differential SQLi detection, no extraction"#;

/// BBS scene-style shaded banner (block gradient), colorized at
/// render time with a cyan-to-green ANSI gradient.
pub(crate) const BANNER_SCENE: &str = r#"███████╗ ██████╗ ██╗     ██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗
██╔════╝██╔═══██╗██║     ██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗
▓▓▓▓▓▓▓╗▓▓║   ▓▓║▓▓║     ▓▓▓▓▓▓▓║▓▓║   ▓▓║▓▓║   ▓▓║▓▓╔▓▓╗ ▓▓║▓▓║  ▓▓║
╚════▓▓║▓▓║▄▄ ▓▓║▓▓║     ▓▓╔══▓▓║▓▓║   ▓▓║▓▓║   ▓▓║▓▓║╚▓▓╗▓▓║▓▓║  ▓▓║
▒▒▒▒▒▒▒║╚▒▒▒▒▒▒╔╝▒▒▒▒▒▒▒╗▒▒║  ▒▒║╚▒▒▒▒▒▒╔╝╚▒▒▒▒▒▒╔╝▒▒║ ╚▒▒▒▒║▒▒▒▒▒▒╔╝
╚══════╝ ╚══▀▀═╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝
  ░▒▓ sqlhound · differential SQLi detection ▓▒░"#;

/// Halftone dot-matrix banner, rotating with the scene banner.
pub(crate) const BANNER_DOTS: &str = r#"⡧⠋⠋⠋⠋⠋⠉⠉⠙⠙⠙⠙⠉⠉⠋⠋⠋⠋⠋⠉⠙⠙⠙⠙⣙⡉⠉⠋⣋⣋⠋⠋⡉⠙⠙⢙⠙⠙⡉⠉⢋⣋⡋⠋⢋⠉⠙⡙⠙⡙⠙⢉⠉⣋⣋⡋⠋⠋⠉⠙⠙⠙⠙⠙⠉⠉⠋⠋⠋⠋⠋⠉⠙⠙⠙⠙⠉⢽
⡏⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠐⣭⡕⠂⢰⠉⠉⡆⢸⡇⠀⠀⢸⣤⢤⡗⠰⡎⠉⢱⡆⢸⠃⠀⡿⠸⡗⠂⣿⠀⡏⠉⠙⡆⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣹
⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠒⠊⠁⠈⠒⠛⠃⠘⠓⠒⠂⠘⠀⠀⠃⠀⠑⠒⠊⠁⠈⠓⠒⠁⠘⠃⠈⠛⠀⠓⠒⠚⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢺
⣁⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉
⣗⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣺
⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣤⡤⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢼
⡯⠀⠀⠀⠀⠀⠀⠀⠀⠀⢤⢽⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡀⡤⣤⣼⣿⣿⣽⢽⢽⣽⣿⣯⡯⡧⡤⣤⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⢽
⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡏⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠏⡁⠀⠀⠀⠀⠀⠀⠀⠀⣹
⣗⠀⠀⠀⠀⠀⠀⠀⠀⠀⣺⣿⣀⠀⠀⣀⣀⣀⣀⣀⣀⠀⠀⠀⠀⠀⠀⠀⣀⣀⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣗⣖⣇⣉⣛⣹⢻⢺⢺⢻⣛⣛⣇⣇⣃⣗⣖⡂⠀⠀⠀⠀⠀⠀⠀⠀⣺
⡗⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠚⣿⣶⣷⣷⣷⣿⣿⣿⣾⣾⣶⣶⣶⣶⣷⣷⣿⣿⣷⣾⣦⣠⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡄⠓⣗⣿⣿⣾⣾⣺⣺⣾⣾⣷⣗⣗⡗⠓⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⣺
⡧⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢤⣿⣿⡿⡿⡿⣿⣿⣿⣿⢿⢿⣿⣿⣿⡿⡿⣿⣿⣿⣿⢿⠈⢤⣿⣤⣤⡤⡄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡿⡧⡤⣤⡤⠘⠘⠘⠘⠙⠙⠁⡤⡤⡤⡽⡯⠅⠀⠀⠀⠀⠀⠀⠀⠀⢼
⡯⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣽⣿⣿⣯⣯⣿⣿⣿⣿⣽⣽⣽⣿⣿⣿⣯⣯⣿⣿⣿⣿⠍⢠⣽⣿⠿⣿⡯⣯⣧⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⡯⠍⠯⠿⣿⣿⣽⢽⢽⣿⣿⣯⡯⡯⠯⠯⠅⠀⠀⠀⠀⠀⠀⠀⠀⠀⢽
⣇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣿⣿⣿⣿⡟⠟⡻⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡀⢸⣿⠙⣶⣿⣏⣋⡿⣿⡇⠀⠀⠀⠀⠀⠀⠀⠀⣿⣷⣆⣎⣉⣉⣉⣉⣉⣉⣉⣉⣉⣁⣶⣶⣎⡁⠀⠀⠀⠀⠀⠀⠀⠀⣹
⣗⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣻⣿⣟⣗⡇⡃⡂⡂⠈⠘⠚⢺⣻⣛⣟⣟⣗⣟⣟⣿⡛⠂⠘⠚⣀⣿⣟⣗⣒⣷⣾⣷⣂⡀⠀⠀⠀⠀⠀⠀⣁⠓⢛⣿⣿⣻⣺⣺⣺⣾⣿⣟⣗⣗⡗⠓⢃⠀⠀⠀⠀⠀⠀⠀⠀⠀⣺
⡇⠀⠀⠀⠀⠀⠀⠀⠀⢠⣾⣿⣿⣿⠓⡆⡆⡆⠂⠀⠀⠀⠀⠀⠀⣿⣷⡗⠓⣿⣧⠀⠀⠀⢠⣾⣿⣿⡗⢲⣿⣿⣿⣿⠚⠀⢠⢠⣤⠀⠀⣷⣷⣧⣤⣤⣤⠘⠘⠘⠚⠒⡀⣤⡤⣤⣶⡗⠀⠀⠀⠀⠀⠀⠀⠀⠀⢺
⡧⠀⠀⠀⠀⠀⠀⠀⢸⢽⢽⠙⠀⠅⡇⠅⠁⠀⠀⠀⠀⠀⠀⠀⠀⡿⡯⡇⠈⠹⢿⢥⠄⠀⠙⠿⣿⡿⠇⠀⠈⠋⠛⠁⠠⠼⠈⠤⠀⠀⠀⡅⠋⠯⠿⠿⢿⢽⢽⢽⢿⣿⡯⠯⠯⠯⠏⠡⠀⠀⠀⠀⠀⠀⠀⠀⠀⢽
⡏⠀⠀⠀⠀⠀⠀⠀⠈⢹⣽⠀⠀⠍⡇⡀⡀⠀⠀⠀⠀⠀⠀⠀⠀⠯⣯⡇⠀⠀⠈⠹⢽⢴⢀⠀⠉⠉⠀⠀⠀⠀⠀⠀⠀⠀⠉⠤⠉⠀⠀⣯⣧⣦⣆⣈⣉⣉⣉⣉⣉⣉⣉⣅⣤⣦⣾⡯⠅⠀⠀⠀⠀⠀⠀⠀⠀⢽
⡇⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣶⣶⠀⠇⠃⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠟⣗⣖⡆⠀⠀⠘⠸⢺⣲⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠟⠟⣿⣿⣿⣻⣻⣻⣿⣿⣿⣟⡟⡟⠟⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⣸
⣗⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣺
⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢺
⠇⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⣀⢹"#;

pub(crate) fn usage() -> &'static str {
    r#"███████╗ ██████╗ ██╗     ██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗
██╔════╝██╔═══██╗██║     ██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗
███████╗██║   ██║██║     ███████║██║   ██║██║   ██║██╔██╗ ██║██║  ██║
╚════██║██║▄▄ ██║██║     ██╔══██║██║   ██║██║   ██║██║╚██╗██║██║  ██║
███████║╚██████╔╝███████╗██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝
╚══════╝ ╚══▀▀═╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝
  sqlhound 1.30.0 · differential SQLi detection, no extraction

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

pub(crate) fn command_usage(command: CommandKind) -> String {
    let common = r#"
COMMON OPTIONS:
  -H, --header 'K: V'       extra header, repeatable
  -b, --cookie 'a=1; b=2'   cookie value, repeatable
  --param NAME              test only this parameter (name, leaf, or path)
  --orm-probes              ORM operator/lookup probes
  --render-cmd CMD          render pages with an external headless
                            browser; {url} is substituted, stdout
                            is parsed as HTML (SPA support)
  --oob-listen PORT         built-in OOB HTTP listener for callback
                            confirmation (see --oob-host)
  --oob-host HOST           host the target uses to reach the
                            listener (default 127.0.0.1)
  --tamper LIST             payload transforms: space2comment,
                            randomcase, between, charencode
  --app-model FILE          persistent application model: known
                            pages/forms/findings seed later runs
  --session-file FILE       resume: skip finished tasks, findings
                            are saved after each task
  --login-url URL           log in first (CSRF hidden fields are
                            harvested from the login page)
  --login-data DATA         login form data (user=..&pass=..)
  --proxy URL               HTTP/HTTPS/SOCKS5 proxy (e.g. Burp
                            http://127.0.0.1:8080)
  --header-probes           header/cookie injection surfaces
                            (User-Agent, Referer, X-Forwarded-For,
                            cookies from --cookie)
  --allow-timing            bounded timing probes (off by default)
  --profile NAME            stealth | balanced | aggressive presets
  --identity NAME=COOKIE    extra identity for differential (repeatable)
  --ai-probes               text-to-SQL canary questions, capped POSSIBLE
  --waf-probe               WAF fingerprint + measured tamper choice
  --variants                Variant hunting: sibling contexts of a patched surface
  --auth-probes             Auth differential: login bypass pairs + user enumeration
  --so-id                   second-order numeric stored-ID variants
  --budget N                hard request budget for this run
  --deep                    extra payload families: OR, double-quote,
                            conditional-error, WAF comment-space,
                            numeric closings (more requests)
  --delay-ms, --delay N     delay between requests (default 150)
  --threads N               parallel scan tasks, 1-16 (default 1)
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
        CommandKind::Scan => format!(
            r#"sqlhound scan — scan one target

USAGE:
  sqlhound scan <URL> [OPTIONS]
  sqlhound scan --request-file <FILE> [OPTIONS]

TARGET:
  <URL>                     positional target URL (or -u/--url)
  --json-body, --data-json JSON
                            POST JSON object; nested scalar fields by path
  --form-body, --data-form DATA
                            POST form data (a=1&b=2)
  --data-multipart DATA     POST multipart/form-data fields (a=1&b=2)
  --data-xml XML            POST XML body; leaf text nodes are probed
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
  sqlhound scan --request-file examples/private-search.http"#
        ),
        CommandKind::Crawl => format!(
            r#"sqlhound crawl — crawl same-origin pages, scan links and forms

USAGE:
  sqlhound crawl <URL> [OPTIONS]

OPTIONS:
  --depth, --crawl-depth N        crawl depth (default 2)
  --max-pages, --crawl-max-pages N
                                  crawl page cap (default 50)
{common}

EXAMPLE:
  sqlhound crawl http://127.0.0.1:18080/ --depth 3"#
        ),
        CommandKind::Discover => format!(
            r#"sqlhound discover — crawl + API surface discovery (alias: api)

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
  sqlhound discover http://127.0.0.1:18080/"#
        ),
        CommandKind::Canary => format!(
            r#"sqlhound canary — automatic canary graph (alias: graph)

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
  sqlhound canary http://127.0.0.1:18080/ -b 'session=user' --trigger-cookie 'session=admin'"#
        ),
        CommandKind::SecondOrder => format!(
            r#"sqlhound second-order — stored-payload matrix (alias: so)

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
  sqlhound second-order --store examples/so-store.http --trigger examples/so-trigger.http"#
        ),
        CommandKind::Legacy => usage().to_string(),
    }
}

pub(crate) fn shell_completions(shell: &str) -> Result<String, String> {
    let commands = CLI_COMMANDS.join(" ");
    let flags = CLI_VALUE_FLAGS
        .iter()
        .chain(CLI_BOOLEAN_FLAGS.iter())
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    match shell {
        "bash" => Ok(format!(
            r#"# bash completion for sqlhound
_sqlhound() {{
    local cur="${{COMP_WORDS[COMP_CWORD]}}"
    COMPREPLY=( $(compgen -W "{commands} {flags}" -- "$cur") )
}}
complete -F _sqlhound sqlhound
"#
        )),
        "zsh" => Ok(format!(
            r#"#compdef sqlhound
_sqlhound() {{
    local -a commands flags
    commands=({commands})
    flags=({flags})
    _arguments '*: :($commands $flags)'
}}
_sqlhound "$@"
"#
        )),
        "fish" => {
            let mut out =
                format!("complete -c sqlhound -n __fish_use_subcommand -a '{commands}'\n");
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

pub(crate) fn levenshtein(a: &str, b: &str) -> usize {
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

pub(crate) fn suggest<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str> {
    candidates
        .iter()
        .map(|candidate| (levenshtein(input, candidate), *candidate))
        .filter(|(distance, candidate)| {
            *distance <= 2 || candidate.starts_with(input) || input.starts_with(candidate)
        })
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, candidate)| candidate)
}

pub(crate) fn unknown_cli_error(kind: &str, input: &str, candidates: &[&str]) -> String {
    match suggest(input, candidates) {
        Some(candidate) => format!("unknown {kind} '{input}'; did you mean '{candidate}'?"),
        None => format!("unknown {kind} '{input}'"),
    }
}

/// Expand --flag=value into --flag value for known value flags.
pub(crate) fn expand_flag_equals(args: Vec<String>) -> Result<Vec<String>, String> {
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

pub(crate) enum CliAction {
    Run(CommandKind, Vec<String>),
    Print(String),
}

/// Resolve help/version/completions, the subcommand (possibly after
/// global boolean flags), and --flag=value syntax.
pub(crate) fn preprocess_cli_args(raw: Vec<String>) -> Result<CliAction, String> {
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
            "version" => {
                return Ok(CliAction::Print(format!(
                    "sqlhound {}",
                    env!("CARGO_PKG_VERSION")
                )))
            }
            "completions" => {
                let shell = args
                    .get(1)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_subcommands_aliases_and_flag_equals() {
        let run = |args: Vec<&str>| {
            preprocess_cli_args(args.into_iter().map(|s| s.to_string()).collect()).unwrap()
        };
        match run(vec!["scan", "http://127.0.0.1/search?q=books", "--delay=1"]) {
            CliAction::Run(command, args) => {
                assert_eq!(command, CommandKind::Scan);
                assert_eq!(
                    args,
                    vec!["http://127.0.0.1/search?q=books", "--delay", "1"]
                );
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
            CliAction::Print(text) => {
                assert_eq!(text, format!("sqlhound {}", env!("CARGO_PKG_VERSION")))
            }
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
        assert!(usage().starts_with(BANNER));
        assert!(BANNER.lines().all(|l| l.chars().count() <= 72));
    }
}
