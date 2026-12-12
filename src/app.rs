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
    if params.is_empty()
        && cfg.orm_relations.is_empty()
        && cfg.second_order.is_none()
        && !cfg.crawl
        && !cfg.header_probes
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

    if let Some(port) = cfg.oob_listen {
        match start_oob_listener(port) {
            Ok(hits) => scanner.oob_hits = Some(hits),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }
    if cfg.login_url.is_some() {
        if let Err(e) = scanner.relogin() {
            eprintln!("error: login failed: {e}");
            std::process::exit(1);
        }
    }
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

    let header_params: Vec<TargetParam> = if cfg.header_probes && !cfg.canary_graph {
        header_target_params(&cfg)
            .into_iter()
            .filter(|p| cfg.only_param.as_deref().is_none_or(|only| p.matches(only)))
            .collect()
    } else {
        Vec::new()
    };
    let base_tasks = if cfg.crawl {
        crawl_tasks.len()
    } else {
        params.len()
    } + header_params.len();
    let mut total = base_tasks
        + cfg.orm_relations.len()
        + cfg.cross_canaries.len()
        + usize::from(cfg.second_order.is_some())
        + if cfg.identities.is_empty() {
            0
        } else if cfg.crawl {
            let mut surfaces: Vec<String> = crawl_tasks
                .iter()
                .map(|t| format!("{} {}", t.method, t.url.path))
                .collect();
            surfaces.sort();
            surfaces.dedup();
            surfaces.len()
        } else {
            1
        }
        + usize::from(cfg.ai_probes && !params.is_empty())
        + usize::from(cfg.waf_probe && !params.is_empty())
        + usize::from(cfg.variants && !params.is_empty())
        + usize::from(cfg.auth_probes && !params.is_empty());
    // Resume: load finished findings for this exact target.
    let session_target = format!("{method} {target}");
    let mut loaded_findings: Vec<Finding> = Vec::new();
    if let Some(path) = &cfg.session_file {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(doc) = serde_json::from_str::<Value>(&text) {
                if doc.get("target").and_then(|t| t.as_str()) == Some(session_target.as_str()) {
                    if let Some(items) = doc.get("findings").and_then(|f| f.as_array()) {
                        for item in items {
                            loaded_findings.push(Finding {
                                param: item
                                    .get("param")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or_default()
                                    .to_string(),
                                score: item.get("score").and_then(|v| v.as_i64()).unwrap_or(0)
                                    as i32,
                                evidence: item
                                    .get("evidence")
                                    .and_then(|v| v.as_array())
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|e| e.as_str().map(|x| x.to_string()))
                                            .collect()
                                    })
                                    .unwrap_or_default(),
                                proof: vec![],
                            });
                        }
                    }
                }
            }
        }
    }
    let done_labels: std::collections::HashSet<String> =
        loaded_findings.iter().map(|f| f.param.clone()).collect();
    let mode = if cfg.canary_graph {
        format!(
            "command={} canary-graph repeats={} delay={}ms crawl_pages={crawl_pages} identities={} (writes markers in POST forms)",
            cfg.command.name(),
            cfg.repeats, cfg.delay_ms,
            if trigger_identity_headers(&cfg).is_some() { "base+trigger" } else { "base" },
        )
    } else {
        format!(
            "command={} tasks={total} repeats={} delay={}ms threads={} orm={} timing={} deep={}{}",
            cfg.command.name(),
            cfg.repeats,
            cfg.delay_ms,
            cfg.threads,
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
    let mut findings: Vec<Finding> = loaded_findings;
    let mut index = 0usize;
    macro_rules! run_task {
        ($label:expr, $result:expr) => {{
            index += 1;
            ui.progress(index, total, $label);
            match $result {
                Ok(f) => {
                    ui.render_finding(&f);
                    findings.push(f);
                    if let Some(path) = &cfg.session_file {
                        let doc = serde_json::json!({
                            "target": session_target,
                            "findings": findings.iter().map(|x| serde_json::json!({
                                "param": x.param, "score": x.score, "evidence": x.evidence,
                            })).collect::<Vec<_>>(),
                        });
                        let tmp = format!("{path}.tmp");
                        if std::fs::write(&tmp, doc.to_string()).is_ok() {
                            let _ = std::fs::rename(&tmp, path);
                        }
                    }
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
    } else {
        // Unified work list: crawl tasks carry their own target,
        // direct params use the seed target.
        struct Work<'w> {
            label: String,
            url: Url,
            method: String,
            body: Option<BodyKind>,
            param: &'w TargetParam,
        }
        let mut work: Vec<Work> = if cfg.crawl {
            crawl_tasks
                .iter()
                .map(|task| Work {
                    label: format!(
                        "{} [{} {} via {}]",
                        task.param.label(),
                        task.method,
                        task.url.path,
                        task.source
                    ),
                    url: task.url.clone(),
                    method: task.method.clone(),
                    body: task.body.clone(),
                    param: &task.param,
                })
                .collect()
        } else {
            params
                .iter()
                .map(|param| Work {
                    label: param.label(),
                    url: cfg.url.clone(),
                    method: cfg.method.clone(),
                    body: cfg.body.clone(),
                    param,
                })
                .collect()
        };
        for param in &header_params {
            work.push(Work {
                label: param.label(),
                url: cfg.url.clone(),
                method: cfg.method.clone(),
                body: cfg.body.clone(),
                param,
            });
        }
        let before = work.len();
        work.retain(|item| !done_labels.contains(&item.label));
        total -= before - work.len();
        if cfg.threads > 1 && work.len() > 1 {
            // Parallel workers, each with its own scanner/client;
            // a shared counter keeps the global request cap honest.
            // Findings render in task order once workers finish.
            let shared = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(scanner.requests));
            let workers = cfg.threads.min(work.len());
            let results: Vec<(usize, Result<Finding, String>, usize)> =
                std::thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for w in 0..workers {
                        let shared = shared.clone();
                        let cfg_ref = &cfg;
                        let session = scanner.session_cookies.clone();
                        let oob = scanner.oob_hits.clone();
                        let work_ref = &work;
                        handles.push(scope.spawn(move || {
                            let mut out = Vec::new();
                            let mut worker = match Scanner::new(cfg_ref) {
                                Ok(mut sc) => {
                                    sc.shared_requests = Some(shared);
                                    sc.session_cookies = session;
                                    sc.oob_hits = oob;
                                    sc
                                }
                                Err(e) => {
                                    return vec![(usize::MAX, Err(e), 0)];
                                }
                            };
                            let mut i = w;
                            while i < work_ref.len() {
                                let item = &work_ref[i];
                                worker.set_target(
                                    item.url.clone(),
                                    item.method.clone(),
                                    item.body.clone(),
                                );
                                let result = worker.scan_param(item.param).map(|mut f| {
                                    f.param = item.label.clone();
                                    f
                                });
                                out.push((i, result, worker.requests));
                                i += workers;
                            }
                            out
                        }));
                    }
                    let mut all = Vec::new();
                    for h in handles {
                        if let Ok(part) = h.join() {
                            all.extend(part);
                        }
                    }
                    all.sort_by_key(|(i, _, _)| *i);
                    all
                });
            // The shared counter is the truth for total requests.
            scanner.requests = shared.load(std::sync::atomic::Ordering::Relaxed);
            for (i, result, _) in results {
                if i == usize::MAX {
                    if let Err(e) = result {
                        eprintln!("error: scan failed: {e}");
                        std::process::exit(1);
                    }
                    continue;
                }
                let label = work[i].label.clone();
                run_task!(&label, result);
            }
        } else {
            for item in &work {
                scanner.set_target(item.url.clone(), item.method.clone(), item.body.clone());
                let label = item.label.clone();
                run_task!(
                    &label,
                    scanner.scan_param(item.param).map(|mut f| {
                        f.param = label.clone();
                        f
                    })
                );
            }
        }
        scanner.set_target(cfg.url.clone(), cfg.method.clone(), cfg.body.clone());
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
    if cfg.waf_probe && !params.is_empty() {
        let param = params[0].clone();
        run_task!("waf [fingerprint]", scanner.scan_waf_fingerprint(&param));
    }
    if cfg.variants && !params.is_empty() {
        let param = params[0].clone();
        run_task!("variants [post-patch]", scanner.scan_variants(&param));
    }
    if cfg.auth_probes && !params.is_empty() {
        let param = params[0].clone();
        run_task!(
            "auth [differential]",
            scanner.scan_auth_differential(&param)
        );
    }
    if cfg.ai_probes && !params.is_empty() {
        let param = params[0].clone();
        run_task!("ai [text-to-sql]", scanner.scan_ai_differential(&param));
    }
    if !cfg.identities.is_empty() && cfg.crawl {
        // Multi-identity differential on every crawled surface,
        // deduplicated by method+path.
        let mut seen: Vec<String> = Vec::new();
        for task in &crawl_tasks {
            let key = format!("{} {}", task.method, task.url.path);
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            scanner.set_target(task.url.clone(), task.method.clone(), task.body.clone());
            let label = format!("identities [{} {}]", task.method, task.url.path);
            run_task!(
                &label,
                scanner.scan_identity_differential().map(|mut f| {
                    f.param = label.clone();
                    f
                })
            );
        }
        scanner.set_target(cfg.url.clone(), cfg.method.clone(), cfg.body.clone());
    } else if !cfg.identities.is_empty() {
        run_task!(
            "identities [differential]",
            scanner.scan_identity_differential()
        );
    }

    // Persistent application model: merge this run into the map.
    if let Some(path) = &cfg.app_model {
        let prev: Value = std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        let runs = prev.get("runs").and_then(|r| r.as_u64()).unwrap_or(0) + 1;
        let mut pages: Vec<String> = prev
            .get("pages")
            .and_then(|p| p.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let mut forms: Vec<Value> = prev
            .get("forms")
            .and_then(|f| f.as_array())
            .cloned()
            .unwrap_or_default();
        if let Some(d) = &discovery {
            for (url, _) in &d.pages {
                let u = url_to_string(url);
                if !pages.contains(&u) {
                    pages.push(u);
                }
            }
            for form in &d.forms {
                let entry = serde_json::json!({
                    "page": url_to_string(&form.page),
                    "action": url_to_string(&form.action),
                    "method": form.method,
                    "fields": form.fields.iter().map(|(n, _, t)| {
                        serde_json::json!({"name": n, "type": t})
                    }).collect::<Vec<_>>(),
                });
                if !forms.contains(&entry) {
                    forms.push(entry);
                }
            }
        }
        // Enriched model: per-surface score history across runs,
        // identity names (never cookie values), and task graph.
        let mut history: Vec<Value> = prev
            .get("history")
            .and_then(|h| h.as_array())
            .cloned()
            .unwrap_or_default();
        history.push(serde_json::json!({
            "run": runs,
            "requests": scanner.requests,
            "findings": findings.iter().map(|f| serde_json::json!({
                "param": f.param, "score": f.score,
            })).collect::<Vec<_>>(),
        }));
        if history.len() > 50 {
            history.drain(..history.len() - 50);
        }
        let surfaces: Vec<Value> = {
            let mut seen: Vec<String> = Vec::new();
            let mut out = Vec::new();
            for task in &crawl_tasks {
                let key = format!("{} {}", task.method, task.url.path);
                if !seen.contains(&key) {
                    seen.push(key.clone());
                    out.push(serde_json::json!({
                        "surface": key, "source": task.source,
                    }));
                }
            }
            out
        };
        let doc = serde_json::json!({
            "target": format!("{method} {target}"),
            "runs": runs,
            "pages": pages,
            "forms": forms,
            "surfaces": surfaces,
            "identities": cfg.identities.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
            "history": history,
            "findings": findings.iter().map(|f| serde_json::json!({
                "param": f.param, "score": f.score, "evidence": f.evidence,
            })).collect::<Vec<_>>(),
        });
        let tmp = format!("{path}.tmp");
        if std::fs::write(&tmp, serde_json::to_string_pretty(&doc).unwrap()).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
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
        let report = build_markdown_report(&method, &target, &findings, scanner.requests);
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
