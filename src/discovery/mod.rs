//! Surface discovery: same-origin crawler plus API discovery from JS
//! bundles, OpenAPI documents and GraphQL introspection.

pub(crate) mod api;
pub(crate) mod graphql;
pub(crate) mod js;
pub(crate) mod openapi;

use crate::prelude::*;
pub(crate) use api::*;
pub(crate) use graphql::*;
pub(crate) use js::*;
pub(crate) use openapi::*;

pub(crate) struct CrawlTask {
    pub(crate) param: TargetParam,
    pub(crate) url: Url,
    pub(crate) method: String,
    pub(crate) body: Option<BodyKind>,
    pub(crate) source: String,
}

#[derive(Debug, Clone)]
pub(crate) struct FormDef {
    pub(crate) action: String,
    pub(crate) method: String,
    pub(crate) fields: Vec<(String, String, String)>, // name, value, input type
}

/// A form as discovered on a crawled page, with its action resolved
/// same-origin. The canary graph plants into these.
#[derive(Debug, Clone)]
pub(crate) struct DiscoveredForm {
    pub(crate) page: Url,
    pub(crate) action: Url,
    pub(crate) method: String,
    pub(crate) fields: Vec<(String, String, String)>, // name, value, input type
}

pub(crate) struct CrawlOutcome {
    pub(crate) tasks: Vec<CrawlTask>,
    /// Visited pages with their response bodies, in visit order.
    pub(crate) pages: Vec<(Url, String)>,
    pub(crate) forms: Vec<DiscoveredForm>,
    pub(crate) api_stats: ApiDiscoveryStats,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct ApiDiscoveryStats {
    pub(crate) scripts: usize,
    pub(crate) js_tasks: usize,
    pub(crate) openapi_docs: usize,
    pub(crate) openapi_tasks: usize,
    pub(crate) graphql_endpoints: usize,
    pub(crate) graphql_tasks: usize,
}

/// Decode the HTML/XML entities that actually appear in href/action/loc
/// values. Without this, `/search?q=a&amp;sort=id` crawls as a bogus
/// `amp;sort` parameter and the real sort surface is never tested.
pub(crate) fn html_unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let Some(end) = tail.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let entity = &tail[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

pub(crate) fn html_attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut search = 0;
    while let Some(pos) = lower[search..].find(name) {
        let start = search + pos;
        let before_ok =
            start == 0 || matches!(lower.as_bytes()[start - 1], b' ' | b'\t' | b'\n' | b'<');
        let rest = &tag[start + name.len()..];
        let rest_trim = rest.trim_start();
        if before_ok && rest_trim.starts_with('=') {
            let value = rest_trim[1..].trim_start();
            if let Some(stripped) = value.strip_prefix('"') {
                return stripped.split('"').next().map(html_unescape);
            }
            if let Some(stripped) = value.strip_prefix('\'') {
                return stripped.split('\'').next().map(html_unescape);
            }
            return value
                .split(|c: char| c.is_whitespace() || c == '>')
                .next()
                .map(html_unescape);
        }
        search = start + name.len();
    }
    None
}

pub(crate) fn extract_links(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut search = 0;
    while let Some(pos) = lower[search..].find("<a") {
        let start = search + pos;
        let end = lower[start..]
            .find('>')
            .map(|e| start + e)
            .unwrap_or(html.len());
        if let Some(href) = html_attr(&html[start..end], "href") {
            out.push(href);
        }
        search = end + 1;
    }
    out
}

/// `<base href>` re-roots every relative link/form action on the page;
/// ignoring it sends the crawler to paths that do not exist.
pub(crate) fn extract_base_href(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<base")?;
    let end = lower[start..]
        .find('>')
        .map(|e| start + e)
        .unwrap_or(html.len());
    html_attr(&html[start..end], "href")
}

pub(crate) fn parse_forms(html: &str) -> Vec<FormDef> {
    let lower = html.to_ascii_lowercase();
    let mut forms = Vec::new();
    let mut search = 0;
    while let Some(pos) = lower[search..].find("<form") {
        let start = search + pos;
        let tag_end = lower[start..]
            .find('>')
            .map(|e| start + e)
            .unwrap_or(html.len());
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
        // Selects are classic sort/filter surfaces.
        let mut ssearch = 0;
        while let Some(spos) = inner_lower[ssearch..].find("<select") {
            let sstart = ssearch + spos;
            let stag_end = inner_lower[sstart..]
                .find('>')
                .map(|e| sstart + e)
                .unwrap_or(inner.len());
            if let Some(name) = html_attr(&inner[sstart..stag_end], "name") {
                let close = inner_lower[stag_end..]
                    .find("</select")
                    .map(|e| stag_end + e)
                    .unwrap_or(inner.len());
                let options = &inner[stag_end..close];
                let options_lower = &inner_lower[stag_end..close];
                let mut value = String::new();
                if let Some(opos) = options_lower.find("<option") {
                    let oend = options_lower[opos..]
                        .find('>')
                        .map(|e| opos + e)
                        .unwrap_or(options.len());
                    value = html_attr(&options[opos..oend], "value").unwrap_or_default();
                }
                fields.push((name, value, "select".into()));
            }
            ssearch = stag_end + 1;
        }
        forms.push(FormDef {
            action,
            method,
            fields,
        });
        search = close + 1;
    }
    forms
}

pub(crate) fn is_csrf_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("csrf") || n.contains("authenticity") || n == "_token" || n.ends_with("_token")
}

pub(crate) fn is_testable_input(itype: &str) -> bool {
    matches!(
        itype,
        "text"
            | "search"
            | "number"
            | "hidden"
            | "email"
            | "url"
            | "tel"
            | "textarea"
            | "select"
            | ""
    )
}

pub(crate) fn default_field_value(name: &str, value: &str, itype: &str) -> String {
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
pub(crate) fn resolve_url(base: &Url, href: &str) -> Option<Url> {
    resolve_url_inner(base, href, false)
}

/// Same-origin resolution that keeps static assets (JS bundles).
pub(crate) fn resolve_asset_url(base: &Url, href: &str) -> Option<Url> {
    resolve_url_inner(base, href, true)
}

pub(crate) fn resolve_url_inner(base: &Url, href: &str, allow_static: bool) -> Option<Url> {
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
        format!(
            "{}://{}:{}{}?{}",
            base.scheme, base.host, base.port, base.path, q
        )
    } else {
        let dir = match base.path.rfind('/') {
            Some(i) => &base.path[..=i],
            None => "/",
        };
        format!(
            "{}://{}:{}{}{}",
            base.scheme, base.host, base.port, dir, no_frag
        )
    };
    let url = parse_url(&absolute).ok()?;
    if url.scheme != base.scheme || url.host != base.host || url.port != base.port {
        return None;
    }
    // Skip static assets unless the caller is mining JS bundles.
    if !allow_static {
        let path_lower = url.path.to_ascii_lowercase();
        if [
            ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
            ".pdf",
        ]
        .iter()
        .any(|ext| path_lower.ends_with(ext))
        {
            return None;
        }
    }
    Some(url)
}

pub(crate) fn url_to_string(url: &Url) -> String {
    let mut full = format!("{}://{}:{}{}", url.scheme, url.host, url.port, url.path);
    if !url.params.is_empty() {
        full.push('?');
        full.push_str(&build_form_body(&url.params));
    }
    full
}

/// URL template: identifier segments collapse to {id}/{uuid}/{hex}
/// and query values drop out, so /products/1, /products/2 and
/// /products/3?page=2 are one crawl target, not three. This is the
/// main defense against pagination/catalog explosion.
pub(crate) fn url_template(url: &Url) -> String {
    let mut key = url
        .path
        .split('/')
        .map(|seg| match segment_kind(seg) {
            Some(kind) => format!("{{{kind}}}"),
            None => seg.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/");
    if !url.params.is_empty() {
        let mut names: Vec<&str> = url.params.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        key.push('?');
        key.push_str(&names.join("&"));
    }
    key
}

pub(crate) fn url_key(url: &Url) -> String {
    url_template(url)
}

/// State-changing GET endpoints a crawler must never follow.
pub(crate) fn is_dangerous_path(path: &str) -> bool {
    path.split('/').any(|seg| {
        let s = seg.to_ascii_lowercase();
        [
            "logout", "signout", "sign-out", "delete", "remove", "destroy",
        ]
        .iter()
        .any(|w| s.contains(w))
    })
}

/// Crawl priority: parameterized, search/filter/sort and API-ish
/// URLs first; pagination-only and deep pages last. The page budget
/// is spent where SQLi actually lives.
pub(crate) fn crawl_priority(url: &Url, depth: usize) -> i32 {
    let mut score: i32 = 0;
    let path = url.path.to_ascii_lowercase();
    if !url.params.is_empty() {
        score += 50;
    }
    const HOT_PARAMS: &[&str] = &[
        "q", "query", "search", "keyword", "sort", "order", "orderby", "filter", "id", "user",
        "category", "cat", "name", "title", "author", "tag",
    ];
    if url
        .params
        .iter()
        .any(|(n, _)| HOT_PARAMS.contains(&n.to_ascii_lowercase().as_str()))
    {
        score += 30;
    }
    if url.params.len() == 1
        && matches!(
            url.params[0].0.to_ascii_lowercase().as_str(),
            "page" | "p" | "offset" | "cursor"
        )
    {
        score -= 30;
    }
    const HOT_PATHS: &[&str] = &[
        "search", "api", "catalog", "product", "user", "order", "report", "export", "admin",
        "filter", "list", "item", "invoice", "account",
    ];
    if HOT_PATHS.iter().any(|w| path.contains(w)) {
        score += 20;
    }
    if url.path.split('/').any(|seg| segment_kind(seg).is_some()) {
        score += 15;
    }
    score - (depth as i32) * 5
}

/// Sitemap URLs declared in robots.txt.
pub(crate) fn robots_sitemaps(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("sitemap") {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
        .collect()
}

/// <loc> entries of a sitemap.xml document.
pub(crate) fn sitemap_locs(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<loc>") {
        let after = &rest[start + 5..];
        let Some(end) = after.find("</loc>") else {
            break;
        };
        out.push(html_unescape(after[..end].trim()));
        rest = &after[end + 6..];
    }
    out
}

pub(crate) fn is_sitemap_index(xml: &str) -> bool {
    xml.contains("<sitemapindex")
}

/// Priority same-origin crawl from the seed URL. Discovers links with query
/// parameters and HTML forms; returns deduplicated scan tasks by
/// method + path + parameter-name signature.
pub(crate) fn crawl(scanner: &mut Scanner, cfg: &Config) -> CrawlOutcome {
    crawl_with_headers(scanner, cfg, None)
}

/// Same-origin crawl under an explicit identity (None = base identity).
/// The canary graph uses this to discover trigger pages that only the
/// alternate (admin) identity can see.
pub(crate) fn crawl_with_headers(
    scanner: &mut Scanner,
    cfg: &Config,
    headers: Option<&[(String, String)]>,
) -> CrawlOutcome {
    use std::collections::HashSet;
    // (priority, insertion order, url, depth); pop highest priority,
    // earliest insertion on ties.
    let mut queue: Vec<(i32, usize, Url, usize)> = Vec::new();
    let mut seq = 0usize;
    let mut visited: HashSet<String> = HashSet::new();
    let mut task_sigs: HashSet<String> = HashSet::new();
    let mut form_sigs: HashSet<String> = HashSet::new();
    let mut tasks: Vec<CrawlTask> = Vec::new();
    let mut pages: Vec<(Url, String)> = Vec::new();
    let mut forms: Vec<DiscoveredForm> = Vec::new();
    queue.push((crawl_priority(&cfg.url, 0), seq, cfg.url.clone(), 0));
    seq += 1;
    visited.insert(url_key(&cfg.url));
    // Persistent application model: pages known from earlier runs
    // seed the frontier, so a hunt resumes with its map intact.
    if let Some(path) = &cfg.app_model {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(doc) = serde_json::from_str::<Value>(&text) {
                if let Some(pages) = doc.get("pages").and_then(|p| p.as_array()) {
                    for page in pages.iter().filter_map(|p| p.as_str()).take(100) {
                        if let Some(next) = resolve_url(&cfg.url, page) {
                            if next.host == cfg.url.host
                                && !is_dangerous_path(&next.path)
                                && visited.insert(url_key(&next))
                            {
                                let prio = crawl_priority(&next, 1) + 10;
                                queue.push((prio, seq, next, 1));
                                seq += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    // Seed from robots.txt sitemap declarations and /sitemap.xml:
    // declared URLs are the site's own map of interesting pages.
    // Disallow rules are not honored: this is an authorized scanner,
    // and disallowed paths are often the interesting ones.
    let mut sitemap_urls: Vec<Url> = Vec::new();
    let mut robots_url = cfg.url.clone();
    robots_url.path = "/robots.txt".into();
    robots_url.params.clear();
    if let Ok(text) = scanner.fetch_page_with_headers(&robots_url, headers) {
        for declared in robots_sitemaps(&text).into_iter().take(2) {
            if let Some(u) = resolve_asset_url(&cfg.url, &declared) {
                sitemap_urls.push(u);
            }
        }
    }
    let mut default_sitemap = cfg.url.clone();
    default_sitemap.path = "/sitemap.xml".into();
    default_sitemap.params.clear();
    if !sitemap_urls.iter().any(|u| u.path == "/sitemap.xml") {
        sitemap_urls.push(default_sitemap);
    }
    let mut sitemap_seeds = 0usize;
    for sitemap in sitemap_urls {
        if let Ok(xml) = scanner.fetch_page_with_headers(&sitemap, headers) {
            // A sitemap index points at child sitemaps, not pages:
            // expand one level (max 5 children) instead of crawling XML.
            let mut docs = vec![xml];
            if is_sitemap_index(&docs[0]) {
                let children: Vec<Url> = sitemap_locs(&docs[0])
                    .into_iter()
                    .take(5)
                    .filter_map(|loc| resolve_asset_url(&cfg.url, &loc))
                    .collect();
                docs.clear();
                for child in children {
                    if let Ok(child_xml) = scanner.fetch_page_with_headers(&child, headers) {
                        if !is_sitemap_index(&child_xml) {
                            docs.push(child_xml);
                        }
                    }
                }
            }
            for loc in docs.iter().flat_map(|d| sitemap_locs(d)) {
                if sitemap_seeds >= 50 {
                    break;
                }
                sitemap_seeds += 1;
                if let Some(next) = resolve_url(&cfg.url, &loc) {
                    if is_dangerous_path(&next.path) {
                        continue;
                    }
                    if visited.insert(url_key(&next)) {
                        let prio = crawl_priority(&next, 1);
                        queue.push((prio, seq, next, 1));
                        seq += 1;
                    }
                }
            }
        }
    }

    while !queue.is_empty() {
        let best = queue
            .iter()
            .enumerate()
            .max_by(|a, b| a.1 .0.cmp(&b.1 .0).then(b.1 .1.cmp(&a.1 .1)))
            .map(|(i, _)| i)
            .unwrap();
        let (_, _, page, depth) = queue.remove(best);
        if pages.len() >= cfg.crawl_max_pages {
            break;
        }
        let html = match scanner.fetch_page_with_headers(&page, headers) {
            Ok(h) => h,
            Err(_) => continue,
        };
        pages.push((page.clone(), html.clone()));
        // Relative links/actions resolve against <base href> when present.
        let effective_base = extract_base_href(&html)
            .and_then(|href| resolve_url(&page, &href))
            .unwrap_or_else(|| page.clone());

        // The seed / page itself may carry query or path parameters.
        {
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
                resolve_url(&effective_base, &form.action)
            };
            let Some(action_url) = action_url else {
                continue;
            };
            // Record each distinct form once for the canary graph
            // (same action + field-name signature on several pages is
            // one store surface).
            let form_sig = format!(
                "{} {} {}",
                form.method,
                action_url.path,
                form.fields
                    .iter()
                    .map(|(n, _, _)| n.as_str())
                    .collect::<Vec<_>>()
                    .join("&")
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
                .map(|(name, value, itype)| (name.clone(), default_field_value(name, value, itype)))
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
                if let Some(next) = resolve_url(&effective_base, &href) {
                    if is_dangerous_path(&next.path) {
                        continue;
                    }
                    if visited.insert(url_key(&next)) {
                        let prio = crawl_priority(&next, depth + 1);
                        queue.push((prio, seq, next, depth + 1));
                        seq += 1;
                    }
                }
            }
        }
    }
    CrawlOutcome {
        tasks,
        pages,
        forms,
        api_stats: ApiDiscoveryStats::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crawler_parses_links_forms_and_resolves_urls() {
        let html = r#"<a href="/catalog">c</a><a href='https://example.com/x?q=1'>e</a>
            <form action="/search" method="post">
              <input type="hidden" name="csrf_token" value="tok">
              <input type="text" name="q" value="books">
              <input type="password" name="password">
            </form>
            <form method="get"><input name="sort"></form>"#;
        assert_eq!(
            extract_links(html),
            vec!["/catalog", "https://example.com/x?q=1"]
        );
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
        assert_eq!(
            resolve_url(&base, "/search?q=books").unwrap().path,
            "/search"
        );
        assert_eq!(resolve_url(&base, "other").unwrap().path, "/catalog/other");
        assert!(resolve_url(&base, "https://example.com/x").is_none());
        assert!(resolve_url(&base, "mailto:a@example.test").is_none());
        assert!(resolve_url(&base, "/style.css").is_none());
        assert!(resolve_url(&base, "#frag").is_none());
    }

    #[test]
    fn templates_collapse_ids_and_priority_ranks_hot_urls() {
        let a = parse_url("http://127.0.0.1:18080/products/1").unwrap();
        let b = parse_url("http://127.0.0.1:18080/products/999?page=3").unwrap();
        assert_eq!(url_template(&a), "/products/{id}");
        assert_eq!(url_template(&b), "/products/{id}?page");
        let search = parse_url("http://127.0.0.1:18080/search?q=books").unwrap();
        let page = parse_url("http://127.0.0.1:18080/catalog?page=2").unwrap();
        let plain = parse_url("http://127.0.0.1:18080/about").unwrap();
        assert!(crawl_priority(&search, 1) > crawl_priority(&page, 1));
        assert!(crawl_priority(&page, 1) < crawl_priority(&plain, 1) + 50);
        assert!(is_dangerous_path("/account/logout"));
        assert!(is_dangerous_path("/admin/users/3/delete"));
        assert!(!is_dangerous_path("/products/3"));
        // Path parameters are testable, route names are not.
        let params = path_target_params(&a);
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].value, "1");
        assert_eq!(params[0].leaf, "product_id");
        assert!(matches!(params[0].location, Location::Path(2)));
        // Select fields are parsed with their first option value.
        let forms = parse_forms(
            r#"<form action="/invoices"><select name="sort"><option value="createdAt">date</option></select></form>"#,
        );
        assert_eq!(forms[0].fields[0].0, "sort");
        assert_eq!(forms[0].fields[0].1, "createdAt");
        assert!(is_testable_input("select"));
        // robots/sitemap seeding helpers.
        assert_eq!(
            robots_sitemaps("User-agent: *\nSitemap: http://x/sitemap.xml\n"),
            ["http://x/sitemap.xml"]
        );
        assert_eq!(
            sitemap_locs("<url><loc>http://x/a</loc></url><loc>http://x/b</loc>"),
            ["http://x/a", "http://x/b"]
        );
        // Entities in hrefs/locs decode, <base> is honored, index detected.
        assert_eq!(
            extract_links(r#"<a href="/search?q=a&amp;sort=id">s</a>"#),
            ["/search?q=a&sort=id"]
        );
        assert_eq!(html_unescape("a&#39;b&#x27;c&amp;d"), "a'b'c&d");
        assert_eq!(
            sitemap_locs("<loc>http://x/s?q=a&amp;sort=id</loc>"),
            ["http://x/s?q=a&sort=id"]
        );
        assert_eq!(
            extract_base_href(r#"<head><base href="/app/"></head>"#).as_deref(),
            Some("/app/")
        );
        assert!(is_sitemap_index("<sitemapindex><sitemap/></sitemapindex>"));
        assert!(!is_sitemap_index("<urlset><url/></urlset>"));
    }
}
