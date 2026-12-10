//! API discovery orchestration on top of the crawl outcome.

use crate::prelude::*;

pub(crate) fn crawl_task_signature(task: &CrawlTask) -> String {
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
pub(crate) fn discover_api(scanner: &mut Scanner, cfg: &Config, outcome: &mut CrawlOutcome) {
    let mut stats = ApiDiscoveryStats::default();
    let mut sigs: HashSet<String> = outcome.tasks.iter().map(crawl_task_signature).collect();
    let mut openapi_candidates: Vec<Url> = Vec::new();
    let mut graphql_candidates: Vec<Url> = Vec::new();
    let mut seen_openapi: HashSet<String> = HashSet::new();
    let mut seen_graphql: HashSet<String> = HashSet::new();

    let add_tasks =
        |tasks: Vec<CrawlTask>, outcome: &mut CrawlOutcome, sigs: &mut HashSet<String>| -> usize {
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
                } else if path_lower.contains("graphql") && seen_graphql.insert(url_to_string(&url))
                {
                    graphql_candidates.push(url);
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
        if response
            .get("data")
            .and_then(|d| d.get("__schema"))
            .is_some()
        {
            stats.graphql_endpoints += 1;
        }
        stats.graphql_tasks += add_tasks(tasks, outcome, &mut sigs);
    }

    outcome.api_stats = stats;
}
