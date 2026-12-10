//! Target model: URLs, parameters, request bodies and payload placement.

pub(crate) mod graphql;

use crate::prelude::*;
pub(crate) use graphql::*;

#[derive(Debug, Clone)]
pub(crate) struct Url {
    pub(crate) scheme: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
    pub(crate) params: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum PathSeg {
    Key(String),
    Index(usize),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Location {
    Query(usize),
    Json(Vec<PathSeg>),
    Form(usize),
    /// Index of a path segment (REST id), e.g. /products/42 -> 1.
    Path(usize),
    /// HTTP header name (User-Agent, Referer, X-Forwarded-For, ...).
    Header(String),
    /// Cookie name inside the Cookie header.
    Cookie(String),
    /// Byte span of a text node inside an XML body.
    Xml(usize, usize),
    /// Byte span of a string literal inside a GraphQL query document.
    GraphQLInline(usize, usize),
}

#[derive(Debug, Clone)]
pub(crate) struct TargetParam {
    /// Display name: query/form name, or dotted JSON path (filter.q, items[0].name).
    pub(crate) name: String,
    /// Leaf name used for identifier detection and --param matching.
    pub(crate) leaf: String,
    pub(crate) value: String,
    pub(crate) location: Location,
}

impl TargetParam {
    pub(crate) fn label(&self) -> String {
        match &self.location {
            Location::Query(_) => format!("{} [query]", self.name),
            Location::Json(_) => format!("{} [json]", self.name),
            Location::Form(_) => format!("{} [form]", self.name),
            Location::Path(_) => format!("{} [path]", self.name),
            Location::Header(_) => format!("{} [header]", self.name),
            Location::Cookie(_) => format!("{} [cookie]", self.name),
            Location::Xml(_, _) => format!("{} [xml]", self.name),
            Location::GraphQLInline(_, _) => format!("{} [graphql-inline]", self.name),
        }
    }

    pub(crate) fn matches(&self, only: &str) -> bool {
        only == self.name || only == self.leaf
    }
}

#[derive(Debug, Clone)]
pub(crate) enum BodyKind {
    Json(Value),
    /// GraphQL envelope {query, variables, operationName?}. Scalar fields
    /// under `variables` and inline string arguments in the query document
    /// are probed; everything else in the document is preserved.
    GraphQL(Value),
    Form(Vec<(String, String)>),
    Multipart(Vec<(String, String)>),
    Xml(String),
    /// Opaque body imported from a raw request; preserved verbatim while
    /// query parameters are probed.
    Raw(String, String),
}

impl BodyKind {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            BodyKind::Json(_) => "JSON",
            BodyKind::GraphQL(_) => "GraphQL",
            BodyKind::Form(_) => "form",
            BodyKind::Multipart(_) => "multipart",
            BodyKind::Xml(_) => "XML",
            BodyKind::Raw(_, _) => "raw body",
        }
    }
}
pub(crate) fn parse_url(s: &str) -> Result<Url, String> {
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
    if host.is_empty() {
        return Err("empty host".into());
    }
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

pub(crate) fn scalar_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub(crate) fn path_display(path: &[PathSeg]) -> String {
    let mut out = String::new();
    for seg in path {
        match seg {
            PathSeg::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(k);
            }
            PathSeg::Index(i) => out.push_str(&format!("[{i}]")),
        }
    }
    out
}

pub(crate) fn leaf_name(path: &[PathSeg]) -> String {
    match path.last() {
        Some(PathSeg::Key(k)) => k.clone(),
        Some(PathSeg::Index(i)) => i.to_string(),
        None => String::new(),
    }
}

/// Recursively collect scalar leaves from nested objects/arrays.
/// Depth and count are capped so a huge body cannot explode the scan.
pub(crate) fn json_target_params(body: &Value) -> Vec<TargetParam> {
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

pub(crate) fn parse_form_body(s: &str) -> Vec<(String, String)> {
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

pub(crate) fn build_form_body(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Classify a path segment: Some("id"|"uuid"|"hex") when it looks
/// like a resource identifier rather than a route name.
pub(crate) fn segment_kind(seg: &str) -> Option<&'static str> {
    if seg.is_empty() {
        return None;
    }
    if seg.chars().all(|c| c.is_ascii_digit()) {
        return Some("id");
    }
    let parts: Vec<&str> = seg.split('-').collect();
    if parts.len() == 5
        && parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
        && seg.len() == 36
    {
        return Some("uuid");
    }
    // Order/tracking ids like 5267-1234: dashed alphanumeric token
    // containing a digit.
    if seg.len() >= 5
        && seg.contains('-')
        && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && seg.chars().any(|c| c.is_ascii_digit())
    {
        return Some("id");
    }
    if seg.len() >= 12
        && seg.chars().all(|c| c.is_ascii_hexdigit())
        && seg.chars().any(|c| c.is_ascii_digit())
        && seg.chars().any(|c| c.is_ascii_alphabetic())
    {
        return Some("hex");
    }
    None
}

/// REST path parameters: /products/42/orders/7 -> two testable
/// parameters. Route names (alpha segments) are not parameters.
pub(crate) fn path_target_params(url: &Url) -> Vec<TargetParam> {
    let segments: Vec<&str> = url.path.split('/').collect();
    let mut out = Vec::new();
    for (idx, seg) in segments.iter().enumerate() {
        if segment_kind(seg).is_none() {
            continue;
        }
        let prev = segments[..idx]
            .iter()
            .rev()
            .find(|s| !s.is_empty() && segment_kind(s).is_none());
        let leaf = match prev {
            Some(p) => format!("{}_id", p.trim_end_matches('s')),
            None => "id".to_string(),
        };
        out.push(TargetParam {
            name: format!("{leaf}@path{idx}"),
            leaf,
            value: url_decode(seg),
            location: Location::Path(idx),
        });
    }
    out
}

/// Header/cookie injection surfaces (--header-probes): the classic
/// sqlmap level>=2 surfaces. Cookies come from the operator's own
/// Cookie header; headers use existing values or sane defaults.
pub(crate) fn header_target_params(cfg: &Config) -> Vec<TargetParam> {
    let mut out = Vec::new();
    for (name, default) in [
        ("User-Agent", "sqlhound"),
        ("Referer", "http://127.0.0.1/"),
        ("X-Forwarded-For", "127.0.0.1"),
    ] {
        let value = cfg
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| default.to_string());
        out.push(TargetParam {
            name: name.to_string(),
            leaf: name.to_string(),
            value,
            location: Location::Header(name.to_string()),
        });
    }
    for (k, v) in &cfg.headers {
        if k.eq_ignore_ascii_case("cookie") {
            for pair in v.split(';') {
                if let Some((name, value)) = pair.trim().split_once('=') {
                    out.push(TargetParam {
                        name: name.trim().to_string(),
                        leaf: name.trim().to_string(),
                        value: value.trim().to_string(),
                        location: Location::Cookie(name.trim().to_string()),
                    });
                }
            }
        }
    }
    out
}

/// Full Cookie header value with one cookie replaced (others kept).
pub(crate) fn cookie_header_with(headers: &[(String, String)], name: &str, value: &str) -> String {
    let mut pairs: Vec<String> = Vec::new();
    let mut replaced = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            for pair in v.split(';') {
                let pair = pair.trim();
                if let Some((n, _)) = pair.split_once('=') {
                    if n.trim() == name {
                        pairs.push(format!("{name}={value}"));
                        replaced = true;
                        continue;
                    }
                }
                if !pair.is_empty() {
                    pairs.push(pair.to_string());
                }
            }
        }
    }
    if !replaced {
        pairs.push(format!("{name}={value}"));
    }
    pairs.join("; ")
}

/// Leaf text nodes of an XML body as testable parameters:
/// <search><q>books</q></search> -> q at its byte span.
pub(crate) fn xml_target_params(xml: &str) -> Vec<TargetParam> {
    let mut out = Vec::new();
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let Some(tag_end) = xml[i..].find('>') else {
            break;
        };
        let tag = &xml[i + 1..i + tag_end];
        let name = tag.split_whitespace().next().unwrap_or("");
        i += tag_end + 1;
        if name.is_empty()
            || name.starts_with('/')
            || name.starts_with('?')
            || name.starts_with('!')
        {
            continue;
        }
        let Some(close) = xml[i..].find('<') else {
            break;
        };
        let text = &xml[i..i + close];
        if !text.trim().is_empty() {
            out.push(TargetParam {
                name: name.to_string(),
                leaf: name.to_string(),
                value: text.to_string(),
                location: Location::Xml(i, i + close),
            });
        }
        i += close;
    }
    out
}

pub(crate) fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub(crate) fn build_multipart_body(fields: &[(String, String)]) -> (String, String) {
    let boundary = "----sqlhoundBoundary7MA4YWxkTrZu0gW";
    let mut body = String::new();
    for (name, value) in fields {
        body.push_str(&format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        ));
    }
    body.push_str(&format!("--{boundary}--\r\n"));
    (body, format!("multipart/form-data; boundary={boundary}"))
}

pub(crate) fn target_params(cfg: &Config) -> Vec<TargetParam> {
    target_params_for(&cfg.url, &cfg.body)
}

pub(crate) fn target_params_for(url: &Url, body: &Option<BodyKind>) -> Vec<TargetParam> {
    let mut out: Vec<TargetParam> = url
        .params
        .iter()
        .enumerate()
        .map(|(i, (name, value))| TargetParam {
            name: name.clone(),
            leaf: name.clone(),
            value: value.clone(),
            location: Location::Query(i),
        })
        .collect();
    out.extend(path_target_params(url));
    match body {
        Some(BodyKind::Json(body)) => {
            if is_graphql_envelope(body) {
                out.extend(graphql_target_params(body));
            } else {
                out.extend(json_target_params(body));
            }
        }
        Some(BodyKind::GraphQL(body)) => out.extend(graphql_target_params(body)),
        Some(BodyKind::Form(params)) | Some(BodyKind::Multipart(params)) => {
            out.extend(
                params
                    .iter()
                    .enumerate()
                    .map(|(i, (name, value))| TargetParam {
                        name: name.clone(),
                        leaf: name.clone(),
                        value: value.clone(),
                        location: Location::Form(i),
                    }),
            );
        }
        Some(BodyKind::Xml(xml)) => out.extend(xml_target_params(xml)),
        Some(BodyKind::Raw(_, _)) | None => {}
    }
    out
}

/// Serialize a JSON body, optionally overriding the value at a nested path
/// (string probe or ORM operator object), or inserting an extra key into a
/// parent object (duplicated key, or ORM lookup sibling like `q__exact`).
pub(crate) fn build_json_body(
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
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push_str(&serde_json::to_string(k).unwrap_or_default());
                    out.push(':');
                    path.push(PathSeg::Key(k.clone()));
                    write(v, path, override_path, insert, out);
                    path.pop();
                }
                // Insert an extra key into this object when it is the parent.
                if let Some((parent, key, inserted)) = insert {
                    if parent == path.as_slice() {
                        if !first {
                            out.push(',');
                        }
                        out.push_str(&serde_json::to_string(key).unwrap_or_default());
                        out.push(':');
                        out.push_str(&inserted.to_string());
                    }
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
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
pub(crate) fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        )
        .unwrap();
        let params = json_target_params(&body);
        assert_eq!(params.len(), 4);
        assert!(params.iter().any(|p| p.name == "q" && p.value == "books"));
        assert!(params
            .iter()
            .any(|p| p.name == "filter.sort" && p.leaf == "sort"));
        assert!(params
            .iter()
            .any(|p| p.name == "items[0].name" && p.value == "alpha"));
        assert!(params
            .iter()
            .find(|p| p.name == "filter.sort")
            .unwrap()
            .matches("sort"));
        assert!(params
            .iter()
            .find(|p| p.name == "filter.sort")
            .unwrap()
            .matches("filter.sort"));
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
    fn form_body_roundtrip() {
        let params = parse_form_body("q=hello%20world&sort=createdAt&empty=");
        assert_eq!(params[0], ("q".into(), "hello world".into()));
        assert_eq!(params[2], ("empty".into(), "".into()));
        assert_eq!(
            build_form_body(&params),
            "q=hello%20world&sort=createdAt&empty="
        );
    }
}
