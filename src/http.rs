//! HTTP primitives and Burp-style raw request import.

use crate::prelude::*;

#[derive(Debug, Clone)]
pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) body: String,
    pub(crate) elapsed_ms: u128,
}
pub(crate) struct RawRequest {
    pub(crate) method: String,
    pub(crate) url: Url,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Option<BodyKind>,
}
pub(crate) fn parse_raw_request(text: &str, scheme: Option<&str>) -> Result<RawRequest, String> {
    let normalized = text.replace("\r\n", "\n");
    let (head, body_text) = match normalized.split_once("\n\n") {
        Some((h, b)) => (h, b.trim_end_matches(['\n', '\r'])),
        None => (normalized.trim_end(), ""),
    };
    let mut lines = head.lines();
    let request_line = lines.next().ok_or("empty request file")?.trim();
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or("missing method in request line")?
        .to_ascii_uppercase();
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
        let (k, v) = line
            .split_once(':')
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
            return Err(format!(
                "request target must be a path or absolute URL: {target}"
            ));
        }
        let host = host.ok_or("raw request needs a Host header (or an absolute URL target)")?;
        let host_only = host
            .rsplit_once(':')
            .filter(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
            .map(|(h, _)| h)
            .unwrap_or(&host);
        let scheme = scheme.unwrap_or(if matches!(host_only, "127.0.0.1" | "localhost" | "::1") {
            "http"
        } else {
            "https"
        });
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
    } else if content_type
        .to_ascii_lowercase()
        .contains("application/x-www-form-urlencoded")
    {
        Some(BodyKind::Form(parse_form_body(body_text)))
    } else {
        let ct = if content_type.is_empty() {
            "text/plain".to_string()
        } else {
            content_type
        };
        Some(BodyKind::Raw(body_text.to_string(), ct))
    };
    Ok(RawRequest {
        method,
        url,
        headers,
        body,
    })
}

/// Fold --cookie values into a single Cookie header, preserving any Cookie
/// header that came from a raw request or --header.
pub(crate) fn merge_cookies(headers: &mut Vec<(String, String)>, cookies: &[String]) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_graphql_request_is_detected() {
        let raw = "POST /graphql HTTP/1.1\nHost: 127.0.0.1:18080\nContent-Type: application/json\n\n{\"query\":\"query($q:String){search(q:$q){id}}\",\"variables\":{\"q\":\"books\"}}";
        let parsed = parse_raw_request(raw, None).unwrap();
        assert!(matches!(parsed.body, Some(BodyKind::GraphQL(_))));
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
        assert!(parsed
            .headers
            .iter()
            .any(|(k, v)| k == "Cookie" && v == "session=lab-session"));
        assert!(parsed.headers.iter().any(|(k, _)| k == "Authorization"));
        assert!(!parsed
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length")));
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
}
