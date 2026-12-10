//! Application orchestration: parse, discover, scan, report.

use crate::prelude::*;

pub(crate) fn run() {
    let started = Instant::now();
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            if e.contains("\nUSAGE:") {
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
    let target = format!(
        "{}://{}:{}{}",
        cfg.url.scheme, cfg.url.host, cfg.url.port, cfg.url.path
    );

    let params: Vec<TargetParam> = target_params(&cfg)
        .into_iter()
        .filter(|p| cfg.only_param.as_deref().is_none_or(|only| p.matches(only)))
        .collect();
    if params.is_empty() && cfg.orm_relations.is_empty() && cfg.second_order.is_none() && !cfg.crawl
    {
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
        discovery
            .as_mut()
            .map(|d| std::mem::take(&mut d.tasks))
            .unwrap_or_default()
    }
    .into_iter()
    .filter(|t| {
        cfg.only_param
            .as_deref()
            .is_none_or(|only| t.param.matches(only))
    })
    .collect();
    if cfg.crawl
        && !cfg.canary_graph
        && crawl_tasks.is_empty()
        && cfg.orm_relations.is_empty()
        && cfg.second_order.is_none()
    {
        eprintln!("error: crawl found no testable parameters, forms or API endpoints");
        std::process::exit(2);
    }

    let base_tasks = if cfg.crawl {
        crawl_tasks.len()
    } else {
        params.len()
    };
    let total = base_tasks
        + cfg.orm_relations.len()
        + cfg.cross_canaries.len()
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
            "command={} tasks={total} repeats={} delay={}ms orm={} timing={} deep={}{}",
            cfg.command.name(),
            cfg.repeats,
            cfg.delay_ms,
            if cfg.orm_probes { "on" } else { "off" },
            if cfg.allow_timing { "on" } else { "off" },
            if cfg.deep { "on" } else { "off" },
            if cfg.api_discovery {
                let stats = discovery
                    .as_ref()
                    .map(|d| d.api_stats.clone())
                    .unwrap_or_default();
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
            let label = format!(
                "{} [{} {} via {}]",
                task.param.label(),
                task.method,
                task.url.path,
                task.source
            );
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
        let own = cfg
            .orm_relations
            .iter()
            .find(|r| r.path == cross.path)
            .unwrap();
        let label = format!("{} [cross-tenant]", own.display());
        run_task!(&label, scanner.scan_cross_tenant(own, cross));
    }
    if cfg.second_order.is_some() {
        run_task!("second-order [store->trigger]", scanner.scan_second_order());
    }

    let elapsed_ms = started.elapsed().as_millis();
    if ui.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&build_json_report(
                cfg.command.name(),
                &format!("{method} {target}"),
                &findings,
                scanner.requests,
                elapsed_ms
            ))
            .unwrap()
        );
    } else {
        ui.summary(&findings, scanner.requests, elapsed_ms);
    }

    if let Some(out) = &cfg.out {
        let mut report = String::new();
        report.push_str(
            "# sqlhound report

",
        );
        report.push_str(&format!(
            "Target: `{method} {target}`  
Requests: {}

",
            scanner.requests
        ));
        for f in &findings {
            report.push_str(&format!(
                "## Parameter `{}` — score {} ({})

",
                f.param,
                f.score,
                verdict(f.score)
            ));
            for ev in &f.evidence {
                report.push_str(&format!(
                    "- {ev}
"
                ));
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
