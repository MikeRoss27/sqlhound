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
        "text" | "search" | "number" | "hidden" | "email" | "url" | "tel" | "textarea" | ""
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

pub(crate) fn url_key(url: &Url) -> String {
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
                if let Some(next) = resolve_url(&page, &href) {
                    if visited.insert(url_key(&next)) {
                        queue.push_back((next, depth + 1));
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
}
