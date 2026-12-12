//! Argument parsing and validation into [`crate::config::Config`].

use crate::prelude::*;

pub(crate) fn parse_args() -> Result<Config, String> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.first().map(|a| a.as_str()) == Some("doctor") {
        println!("sqlhound {}", env!("CARGO_PKG_VERSION"));
        let home = std::env::var("HOME").unwrap_or_default();
        let config = format!("{home}/.config/sqlhound/config.toml");
        println!(
            "config {}",
            if std::path::Path::new(&config).exists() {
                config.as_str()
            } else {
                "none (defaults)"
            }
        );
        println!("cache {home}/.cache/sqlhound");
        println!("doctor ok");
        std::process::exit(0);
    }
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
    let mut multipart_s: Option<String> = None;
    let mut xml_s: Option<String> = None;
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
        url: Url {
            scheme: "http".into(),
            host: String::new(),
            port: 80,
            path: "/".into(),
            params: vec![],
        },
        method: String::new(),
        body: None,
        headers: vec![],
        cookies: vec![],
        insecure: false,
        only_param: None,
        authorized: false,
        orm_probes: false,
        header_probes: false,
        ai_probes: false,
        waf_probe: false,
        variants: false,
        auth_probes: false,
        so_id: false,
        budget: None,
        proxy: None,
        login_url: None,
        login_data: None,
        session_file: None,
        app_model: None,
        tamper: vec![],
        oob_listen: None,
        oob_host: None,
        render_cmd: None,
        orm_relations: vec![],
        orm_relation_root: vec![],
        cross_canaries: vec![],
        tenant_b_headers: vec![],
        tenant_b_cookies: vec![],
        second_order: None,
        allow_timing: false,
        deep: false,
        delay_ms: 150,
        threads: 1,
        repeats: 2,
        out: None,
        json_output: false,
        quiet: false,
        verbose: false,
        color: None,
        crawl: matches!(
            command,
            CommandKind::Crawl | CommandKind::Discover | CommandKind::Canary
        ),
        crawl_depth: 2,
        crawl_max_pages: 50,
        canary_graph: command == CommandKind::Canary,
        api_discovery: command == CommandKind::Discover,
        trigger_headers: vec![],
        trigger_cookies: vec![],
        identities: vec![],
        command,
    };
    // Config file defaults (~/.config/sqlhound/config.toml,
    // key = value lines: delay_ms, threads, budget). CLI overrides.
    if let Ok(home) = std::env::var("HOME") {
        if let Ok(text) = std::fs::read_to_string(format!("{home}/.config/sqlhound/config.toml")) {
            for line in text.lines() {
                let Some((key, value)) = line.split_once('=') else {
                    continue;
                };
                let value = value.trim().trim_matches('"');
                match key.trim() {
                    "delay_ms" => cfg.delay_ms = value.parse().unwrap_or(cfg.delay_ms),
                    "threads" => cfg.threads = value.parse().unwrap_or(cfg.threads),
                    "budget" => cfg.budget = value.parse().ok(),
                    _ => {}
                }
            }
        }
    }
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                println!("{}", command_usage(command));
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("sqlhound {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--url" | "-u" => {
                i += 1;
                url_s = Some(args.get(i).ok_or("--url needs a value")?.clone());
            }
            "--json-body" | "--data-json" => {
                i += 1;
                json_s = Some(args.get(i).ok_or("--json-body needs a value")?.clone());
            }
            "--form-body" | "--data-form" => {
                i += 1;
                form_s = Some(args.get(i).ok_or("--form-body needs a value")?.clone());
            }
            "--data-multipart" => {
                i += 1;
                multipart_s = Some(args.get(i).ok_or("--data-multipart needs a value")?.clone());
            }
            "--data-xml" => {
                i += 1;
                xml_s = Some(args.get(i).ok_or("--data-xml needs a value")?.clone());
            }
            "--graphql-query" | "--gql-query" => {
                i += 1;
                graphql_query = Some(args.get(i).ok_or("--graphql-query needs a value")?.clone());
            }
            "--graphql-variables" => {
                i += 1;
                graphql_variables = Some(
                    args.get(i)
                        .ok_or("--graphql-variables needs a value")?
                        .clone(),
                );
            }
            "--graphql-operation-name" => {
                i += 1;
                graphql_operation = Some(
                    args.get(i)
                        .ok_or("--graphql-operation-name needs a value")?
                        .clone(),
                );
            }
            "--header" | "-H" => {
                i += 1;
                let h = args.get(i).ok_or("--header needs a value")?;
                let (k, v) = h
                    .split_once(':')
                    .ok_or("--header must look like 'Name: value'")?;
                cfg.headers
                    .push((k.trim().to_string(), v.trim().to_string()));
            }
            "--cookie" | "-b" => {
                i += 1;
                let c = args
                    .get(i)
                    .ok_or("--cookie needs a value like 'session=abc'")?
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if !c.contains('=') || c.contains('\n') || c.contains('\r') {
                    return Err("--cookie must look like 'name=value' or 'a=1; b=2'".into());
                }
                cfg.cookies.push(c.to_string());
            }
            "--request-file" => {
                i += 1;
                request_file = Some(
                    args.get(i)
                        .ok_or("--request-file needs a file path")?
                        .clone(),
                );
            }
            "--scheme" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("--scheme needs http or https")?
                    .to_ascii_lowercase();
                if v != "http" && v != "https" {
                    return Err("--scheme must be http or https".into());
                }
                scheme = Some(v);
            }
            "--insecure" => cfg.insecure = true,
            "--param" => {
                i += 1;
                cfg.only_param = Some(args.get(i).ok_or("--param needs a value")?.clone());
            }
            "--authorized" => cfg.authorized = true,
            "--orm-probes" => cfg.orm_probes = true,
            "--header-probes" => cfg.header_probes = true,
            "--ai-probes" => cfg.ai_probes = true,
            "--waf-probe" => cfg.waf_probe = true,
            "--variants" => cfg.variants = true,
            "--auth-probes" => cfg.auth_probes = true,
            "--so-id" => cfg.so_id = true,
            "--budget" => {
                i += 1;
                cfg.budget = Some(
                    args.get(i)
                        .ok_or("--budget needs a value")?
                        .parse()
                        .map_err(|_| "invalid --budget")?,
                );
            }
            "--orm-relation" => {
                i += 1;
                let spec = args
                    .get(i)
                    .ok_or("--orm-relation needs a value like customer.email=alice@example.test")?;
                cfg.orm_relations.push(parse_relation_spec(spec)?);
            }
            "--orm-relation-root" => {
                i += 1;
                let root = args
                    .get(i)
                    .ok_or("--orm-relation-root needs a value like filter")?;
                cfg.orm_relation_root = root
                    .split('.')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
            }
            "--orm-cross-canary" => {
                i += 1;
                let spec = args.get(i).ok_or(
                    "--orm-cross-canary needs a value like customer.email=bob@example.test",
                )?;
                cfg.cross_canaries.push(parse_relation_spec(spec)?);
            }
            "--tenant-b-header" => {
                i += 1;
                let h = args.get(i).ok_or("--tenant-b-header needs a value")?;
                let (k, v) = h
                    .split_once(':')
                    .ok_or("--tenant-b-header must look like 'Name: value'")?;
                cfg.tenant_b_headers
                    .push((k.trim().to_string(), v.trim().to_string()));
            }
            "--tenant-b-cookie" => {
                i += 1;
                let c = args
                    .get(i)
                    .ok_or("--tenant-b-cookie needs a value like 'session=abc'")?
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if !c.contains('=') || c.contains('\n') || c.contains('\r') {
                    return Err(
                        "--tenant-b-cookie must look like 'name=value' or 'a=1; b=2'".into(),
                    );
                }
                cfg.tenant_b_cookies.push(c.to_string());
            }
            "--so-store-file" | "--store" => {
                i += 1;
                so_store_file = Some(
                    args.get(i)
                        .ok_or("--so-store-file needs a file path")?
                        .clone(),
                );
            }
            "--so-trigger-file" | "--trigger" => {
                i += 1;
                so_trigger_file = Some(
                    args.get(i)
                        .ok_or("--so-trigger-file needs a file path")?
                        .clone(),
                );
            }
            "--so-wait-ms" => {
                i += 1;
                so_wait_ms = args
                    .get(i)
                    .ok_or("--so-wait-ms needs a value")?
                    .parse()
                    .map_err(|_| "invalid --so-wait-ms")?;
            }
            "--so-poll" => {
                i += 1;
                so_poll = args
                    .get(i)
                    .ok_or("--so-poll needs a value")?
                    .parse()
                    .map_err(|_| "invalid --so-poll")?;
            }
            "--so-trigger-header" | "--trigger-header" => {
                i += 1;
                let h = args.get(i).ok_or("--so-trigger-header needs a value")?;
                let (k, v) = h
                    .split_once(':')
                    .ok_or("--so-trigger-header must look like 'Name: value'")?;
                cfg.trigger_headers
                    .push((k.trim().to_string(), v.trim().to_string()));
            }
            "--so-trigger-cookie" | "--trigger-cookie" => {
                i += 1;
                let c = args
                    .get(i)
                    .ok_or("--so-trigger-cookie needs a value like 'session=abc'")?
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if !c.contains('=') || c.contains('\n') || c.contains('\r') {
                    return Err(
                        "--so-trigger-cookie must look like 'name=value' or 'a=1; b=2'".into(),
                    );
                }
                cfg.trigger_cookies.push(c.to_string());
            }
            "--allow-timing" => cfg.allow_timing = true,
            "--deep" => cfg.deep = true,
            "--identity" => {
                i += 1;
                let raw = args.get(i).ok_or("--identity needs name=cookie")?.clone();
                let (name, cookie) = raw.split_once('=').ok_or("--identity needs name=cookie")?;
                cfg.identities.push((name.to_string(), cookie.to_string()));
            }
            "--profile" => {
                i += 1;
                let name = args.get(i).ok_or("--profile needs a value")?.clone();
                match name.as_str() {
                    "stealth" => {
                        cfg.delay_ms = 500;
                        cfg.threads = 1;
                    }
                    "balanced" => {
                        cfg.delay_ms = 150;
                        cfg.threads = 2;
                    }
                    "aggressive" => {
                        cfg.delay_ms = 25;
                        cfg.threads = 4;
                        cfg.deep = true;
                        cfg.allow_timing = true;
                        cfg.orm_probes = true;
                        cfg.header_probes = true;
                    }
                    other => {
                        return Err(format!(
                            "unknown profile {other} (stealth|balanced|aggressive)"
                        ))
                    }
                }
            }
            "--delay-ms" | "--delay" => {
                i += 1;
                cfg.delay_ms = args
                    .get(i)
                    .ok_or("--delay-ms needs a value")?
                    .parse()
                    .map_err(|_| "invalid --delay-ms")?;
            }
            "--render-cmd" => {
                i += 1;
                cfg.render_cmd = Some(args.get(i).ok_or("--render-cmd needs a command")?.clone());
            }
            "--oob-listen" => {
                i += 1;
                cfg.oob_listen = Some(
                    args.get(i)
                        .ok_or("--oob-listen needs a port")?
                        .parse()
                        .map_err(|_| "invalid --oob-listen port")?,
                );
            }
            "--oob-host" => {
                i += 1;
                cfg.oob_host = Some(args.get(i).ok_or("--oob-host needs a host")?.clone());
            }
            "--tamper" => {
                i += 1;
                let list = args.get(i).ok_or("--tamper needs a list")?.clone();
                for name in list.split(',') {
                    let name = name.trim().to_string();
                    if !["space2comment", "randomcase", "between", "charencode"]
                        .contains(&name.as_str())
                    {
                        return Err(format!("unknown tamper '{name}'"));
                    }
                    cfg.tamper.push(name);
                }
            }
            "--app-model" => {
                i += 1;
                cfg.app_model = Some(args.get(i).ok_or("--app-model needs a path")?.clone());
            }
            "--session-file" => {
                i += 1;
                cfg.session_file = Some(args.get(i).ok_or("--session-file needs a path")?.clone());
            }
            "--login-url" => {
                i += 1;
                cfg.login_url = Some(args.get(i).ok_or("--login-url needs a URL")?.clone());
            }
            "--login-data" => {
                i += 1;
                cfg.login_data = Some(args.get(i).ok_or("--login-data needs a value")?.clone());
            }
            "--proxy" => {
                i += 1;
                cfg.proxy = Some(args.get(i).ok_or("--proxy needs a URL")?.clone());
            }
            "--threads" => {
                i += 1;
                cfg.threads = args
                    .get(i)
                    .ok_or("--threads needs a value")?
                    .parse()
                    .map_err(|_| "invalid --threads")?;
                if cfg.threads == 0 || cfg.threads > 16 {
                    return Err("--threads must be between 1 and 16".into());
                }
            }
            "--repeats" => {
                i += 1;
                cfg.repeats = args
                    .get(i)
                    .ok_or("--repeats needs a value")?
                    .parse()
                    .map_err(|_| "invalid --repeats")?;
            }
            "--out" | "-o" => {
                i += 1;
                cfg.out = Some(args.get(i).ok_or("--out needs a value")?.clone());
            }
            "--json" => cfg.json_output = true,
            "--quiet" | "-q" => cfg.quiet = true,
            "--verbose" | "-v" => cfg.verbose = true,
            "--crawl" => cfg.crawl = true,
            "--canary-graph" => cfg.canary_graph = true,
            "--api-discovery" => cfg.api_discovery = true,
            "--crawl-depth" | "--depth" => {
                i += 1;
                cfg.crawl_depth = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .ok_or("--crawl-depth needs a number")?;
            }
            "--crawl-max-pages" | "--max-pages" => {
                i += 1;
                cfg.crawl_max_pages = args
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .ok_or("--crawl-max-pages needs a number")?;
            }
            "--color" => cfg.color = Some(true),
            "--no-color" => cfg.color = Some(false),
            "--" => {}
            other
                if (other.starts_with("http://") || other.starts_with("https://"))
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
        headers.append(&mut cfg.headers);
        cfg.headers = headers;
    } else if url_s.is_none() && so_store_file.is_some() {
        // Standalone second-order mode: target comes from the templates.
        cfg.url = Url {
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: 80,
            path: "/second-order".into(),
            params: vec![],
        };
        cfg.method = "second-order".into();
    } else {
        let url_s = url_s.ok_or_else(|| command_usage(command))?;
        cfg.url = parse_url(&url_s)?;
        let body_sources = [
            json_s.is_some(),
            form_s.is_some(),
            graphql_query.is_some(),
            multipart_s.is_some(),
            xml_s.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if body_sources > 1 {
            return Err(
                "--json-body, --form-body and --graphql-query are mutually exclusive".into(),
            );
        }
        if graphql_query.is_none() && (graphql_variables.is_some() || graphql_operation.is_some()) {
            return Err("--graphql-variables/--graphql-operation-name need --graphql-query".into());
        }
        if let Some(s) = json_s {
            let v: Value =
                serde_json::from_str(&s).map_err(|e| format!("invalid --json-body: {e}"))?;
            if !v.is_object() {
                return Err("--json-body must be a JSON object".into());
            }
            cfg.body = Some(if is_graphql_envelope(&v) {
                BodyKind::GraphQL(v)
            } else {
                BodyKind::Json(v)
            });
        }
        if let Some(s) = form_s {
            cfg.body = Some(BodyKind::Form(parse_form_body(&s)));
        }
        if let Some(s) = multipart_s {
            cfg.body = Some(BodyKind::Multipart(parse_form_body(&s)));
        }
        if let Some(s) = xml_s {
            cfg.body = Some(BodyKind::Xml(s));
        }
        if let Some(query) = graphql_query {
            cfg.body = Some(BodyKind::GraphQL(build_graphql_envelope(
                &query,
                graphql_variables.as_deref(),
                graphql_operation.as_deref(),
            )?));
        }
        cfg.method = if cfg.body.is_some() {
            "POST".into()
        } else {
            "GET".into()
        };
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
                &store_template.replace("{{payload}}", "shcanary"),
                scheme.as_deref(),
            )?;
            let trigger_raw = parse_raw_request(
                &trigger_template.replace("{{canary}}", "shcanary"),
                scheme.as_deref(),
            )?;
            if cfg.method == "second-order" {
                cfg.url = store_raw.url.clone();
            }
            let so_local = [&store_raw.url.host, &trigger_raw.url.host]
                .iter()
                .all(|h| matches!(h.as_str(), "127.0.0.1" | "localhost" | "::1"));
            if !so_local && !cfg.authorized {
                return Err(
                    "refusing non-localhost second-order target without --authorized".into(),
                );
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
        if request_file.is_some()
            || cfg.body.is_some()
            || cfg.second_order.is_some()
            || !cfg.orm_relations.is_empty()
            || !cfg.cross_canaries.is_empty()
        {
            return Err("--canary-graph takes only --url (plus session/crawl/output options); it cannot be combined with --request-file, a request body, ORM probes or second-order templates".into());
        }
        // The graph discovery is a same-origin crawl; classic parameter
        // probes are not run in this mode (they would store quote payloads
        // in the very fields whose trigger pages we then read).
        cfg.crawl = true;
    }
    if cfg.api_discovery {
        if cfg.canary_graph
            || request_file.is_some()
            || cfg.body.is_some()
            || cfg.second_order.is_some()
            || !cfg.orm_relations.is_empty()
            || !cfg.cross_canaries.is_empty()
        {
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
            if cfg.crawl || cfg.api_discovery || cfg.canary_graph || cfg.second_order.is_some() {
                return Err("scan takes one target; use 'sqlhound crawl', 'sqlhound discover', 'sqlhound canary' or 'sqlhound second-order' for those modes".into());
            }
        }
        CommandKind::Crawl => {
            if cfg.api_discovery
                || cfg.canary_graph
                || cfg.body.is_some()
                || request_file.is_some()
                || cfg.second_order.is_some()
            {
                return Err("crawl takes only a URL (plus session/crawl/probe/output options); use 'sqlhound discover' for API discovery or 'sqlhound canary' for the canary graph".into());
            }
        }
        CommandKind::Discover => {
            if cfg.canary_graph
                || cfg.body.is_some()
                || request_file.is_some()
                || cfg.second_order.is_some()
            {
                return Err(
                    "discover takes only a URL (plus session/crawl/probe/output options)".into(),
                );
            }
        }
        CommandKind::Canary => {
            if cfg.api_discovery
                || cfg.body.is_some()
                || request_file.is_some()
                || cfg.second_order.is_some()
            {
                return Err(
                    "canary takes only a URL (plus session/trigger/crawl/output options)".into(),
                );
            }
        }
        CommandKind::SecondOrder => {
            if cfg.second_order.is_none() {
                return Err("second-order needs --store <FILE> and --trigger <FILE> (see 'sqlhound help second-order')".into());
            }
            if had_url
                || cfg.body.is_some()
                || request_file.is_some()
                || cfg.crawl
                || cfg.api_discovery
                || cfg.canary_graph
            {
                return Err("second-order takes only --store/--trigger templates (plus trigger identity/output options)".into());
            }
        }
        CommandKind::Legacy => {}
    }
    validate_cross_canaries(&cfg.orm_relations, &cfg.cross_canaries)?;
    if cfg.cross_canaries.is_empty()
        && (!cfg.tenant_b_headers.is_empty() || !cfg.tenant_b_cookies.is_empty())
    {
        return Err("--tenant-b-header/--tenant-b-cookie need --orm-cross-canary".into());
    }
    if cfg.repeats == 0 || cfg.repeats > 5 {
        return Err("--repeats must be between 1 and 5".into());
    }
    if target_params(&cfg).is_empty()
        && cfg.orm_relations.is_empty()
        && cfg.second_order.is_none()
        && !cfg.crawl
        && !cfg.canary_graph
        && !cfg.api_discovery
        && !cfg.header_probes
    {
        return Err(
            "nothing to test: add a query/form parameter, a scalar JSON field, or --orm-relation"
                .into(),
        );
    }
    let local = matches!(cfg.url.host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if !local && !cfg.authorized {
        return Err("refusing non-localhost target without --authorized (only scan systems you are authorized to test)".into());
    }
    Ok(cfg)
}
