//! Static mining of JS bundles and inline scripts for API endpoints.

use crate::prelude::*;

pub(crate) fn extract_script_srcs(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut search = 0;
    while let Some(pos) = lower[search..].find("<script") {
        let start = search + pos;
        let end = lower[start..]
            .find('>')
            .map(|e| start + e)
            .unwrap_or(html.len());
        if let Some(src) = html_attr(&html[start..end], "src") {
            out.push(src);
        }
        search = end + 1;
    }
    out
}

pub(crate) fn extract_inline_scripts(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut search = 0;
    while let Some(pos) = lower[search..].find("<script") {
        let start = search + pos;
        let tag_end = lower[start..]
            .find('>')
            .map(|e| start + e)
            .unwrap_or(html.len());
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

pub(crate) struct JsString {
    pub(crate) value: String,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

/// Parse a JS string literal ('...', "..." or `...`) at `start`.
/// Template placeholders are preserved verbatim as ${...}.
pub(crate) fn parse_js_string(source: &str, start: usize) -> Option<(String, usize)> {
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

pub(crate) fn extract_js_strings(source: &str) -> Vec<JsString> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 5000 {
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            if let Some((value, end)) = parse_js_string(source, i) {
                out.push(JsString {
                    value,
                    start: i,
                    end,
                });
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
pub(crate) fn js_const_strings(
    source: &str,
    strings: &[JsString],
) -> std::collections::HashMap<String, String> {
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

pub(crate) fn substitute_js_consts(
    value: &str,
    consts: &std::collections::HashMap<String, String>,
) -> String {
    let mut out = value.to_string();
    for (name, replacement) in consts {
        out = out.replace(&format!("${{{name}}}"), replacement);
    }
    out
}

pub(crate) fn sample_value_for_name(name: &str) -> String {
    let n = name.to_ascii_lowercase();
    if n.contains("sort") || n.contains("order") {
        "createdAt".into()
    } else if n == "id" || n.ends_with("_id") || n.ends_with("id") && n.len() <= 6 {
        "1".into()
    } else if n.contains("email") {
        "alice@example.test".into()
    } else if n.contains("limit")
        || n.contains("page")
        || n.contains("offset")
        || n.contains("count")
    {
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
pub(crate) fn normalize_js_endpoint(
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
    let candidate = if value.starts_with('/')
        || lower.starts_with("http://")
        || lower.starts_with("https://")
    {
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
                (
                    path_part[..split].to_string(),
                    path_part[split..].to_string(),
                )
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
        if segment.contains("${")
            || (segment.starts_with('{') && segment.ends_with('}'))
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
pub(crate) fn parse_js_literal(source: &str, start: usize) -> Option<(Value, usize)> {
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
                    Value::String(s) if s == "books" => Value::String(sample_value_for_name(&key)),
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

pub(crate) struct JsDiscovery {
    pub(crate) tasks: Vec<CrawlTask>,
    pub(crate) openapi_urls: Vec<Url>,
    pub(crate) graphql_urls: Vec<Url>,
}

/// Mine one JS source (bundle or inline script) for API endpoints.
pub(crate) fn js_discovery(source: &str, base: &Url, source_label: &str) -> JsDiscovery {
    let strings = extract_js_strings(source);
    let consts = js_const_strings(source, &strings);
    let mut discovery = JsDiscovery {
        tasks: Vec::new(),
        openapi_urls: Vec::new(),
        graphql_urls: Vec::new(),
    };
    for lit in &strings {
        // SPA route table mining: "/products/:id" style routes
        // become path-parameter tasks even though no <a> exists.
        if lit.value.starts_with('/')
            && lit.value.contains("/:")
            && lit
                .value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/:_-".contains(c))
        {
            let concrete = lit
                .value
                .split('/')
                .map(|seg| {
                    if seg.starts_with(':') {
                        "1".to_string()
                    } else {
                        seg.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            if let Some(url) = resolve_url(base, &concrete) {
                for param in path_target_params(&url) {
                    discovery.tasks.push(CrawlTask {
                        param,
                        url: url.clone(),
                        method: "GET".into(),
                        body: None,
                        source: "spa-route".into(),
                    });
                }
            }
            continue;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let labels: Vec<String> = found
            .tasks
            .iter()
            .map(|t| format!("{} {} {}", t.method, t.url.path, t.param.name))
            .collect();
        assert!(
            labels.contains(&"GET /api/search q".to_string()),
            "{labels:?}"
        );
        assert!(
            labels.contains(&"GET /api/invoices sort".to_string()),
            "{labels:?}"
        );
        assert!(
            labels.contains(&"POST /api/nested-search filter.q".to_string()),
            "{labels:?}"
        );
        assert_eq!(found.tasks.len(), 3);
        let search = found
            .tasks
            .iter()
            .find(|t| t.url.path == "/api/search")
            .unwrap();
        assert_eq!(search.param.value, "books");
        assert_eq!(search.source, "js-bundle");
    }
}
