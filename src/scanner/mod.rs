//! Scanner core: HTTP transport and shared probe plumbing.
//!
//! Feature probes live in submodules as additional `impl Scanner` blocks:
//! [`probes`] (adaptive boolean oracle), [`orm`] (operator/relation/
//! cross-tenant), [`second_order`] (stored-payload templates) and
//! [`canary`] (automatic store -> trigger graph).

pub(crate) mod canary;
pub(crate) mod identity;
pub(crate) mod orm;
pub(crate) mod probes;
pub(crate) mod second_order;

use crate::prelude::*;
pub(crate) use identity::*;
pub(crate) use orm::*;
pub(crate) use second_order::*;

/// POSIX single-quote a shell argument.
pub(crate) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn is_sensitive_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(
        n.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-session-token"
    ) || n.contains("secret")
        || n.contains("password")
}

/// Cookie header for a proof: the tested cookie keeps its payload
/// value, every other cookie value is redacted so the artifact can
/// be shared with a triager without leaking the session.
fn proof_cookie_header(headers: &[(String, String)], name: &str, value: &str) -> String {
    let mut pairs: Vec<String> = Vec::new();
    let mut replaced = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            for pair in v.split(';') {
                let pair = pair.trim();
                if let Some((n, _)) = pair.split_once('=') {
                    let n = n.trim();
                    if n == name {
                        pairs.push(format!("{name}={value}"));
                        replaced = true;
                    } else if !n.is_empty() {
                        pairs.push(format!("{n}=<redacted>"));
                    }
                }
            }
        }
    }
    if !replaced {
        pairs.push(format!("{name}={value}"));
    }
    pairs.join("; ")
}

/// Start the built-in OOB HTTP listener; returns the shared hit log.
pub(crate) fn start_oob_listener(
    port: u16,
) -> Result<std::sync::Arc<std::sync::Mutex<Vec<String>>>, String> {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(("0.0.0.0", port))
        .map_err(|e| format!("OOB listener on port {port} failed: {e}"))?;
    let hits = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let hits_thread = hits.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            if let Some(path) = text.split_whitespace().nth(1) {
                if let Ok(mut hits) = hits_thread.lock() {
                    hits.push(path.to_string());
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });
    Ok(hits)
}

pub(crate) struct Scanner<'a> {
    pub(crate) cfg: &'a Config,
    pub(crate) client: reqwest::blocking::Client,
    pub(crate) requests: usize,
    /// Shared request counter across worker threads: the global cap
    /// holds even when tasks run in parallel.
    pub(crate) shared_requests: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    /// WAF/rate-limit blocks seen; drives adaptive backoff.
    pub(crate) blocks: usize,
    pub(crate) pending_backoff_ms: u64,
    /// Active header/cookie surface: (header name, baseline value).
    pub(crate) surface_header: Option<(String, String)>,
    /// Probe value overriding the surface header for one request.
    pub(crate) surface_override: Option<String>,
    /// Session cookie from --login-url; refreshed on 401.
    pub(crate) session_cookies: Option<String>,
    pub(crate) relogins: usize,
    /// OOB listener hits (request paths), shared with workers.
    pub(crate) oob_hits: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
    pub(crate) cur_url: Url,
    pub(crate) cur_method: String,
    pub(crate) cur_body: Option<BodyKind>,
}

impl<'a> Scanner<'a> {
    pub(crate) fn new(cfg: &'a Config) -> Result<Self, String> {
        let mut builder = reqwest::blocking::Client::builder();
        if let Some(proxy_url) = &cfg.proxy {
            let proxy =
                reqwest::Proxy::all(proxy_url).map_err(|e| format!("invalid --proxy URL: {e}"))?;
            builder = builder.proxy(proxy);
        } else {
            // Never inherit env proxies silently: a scanner must hit
            // the target it was pointed at, localhost included.
            builder = builder.no_proxy();
        }
        let client = builder
            .timeout(Duration::from_secs(10))
            .danger_accept_invalid_certs(cfg.insecure)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("sqlhound/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("HTTP client init failed: {e}"))?;
        Ok(Self {
            cur_url: cfg.url.clone(),
            cur_method: cfg.method.clone(),
            cur_body: cfg.body.clone(),
            cfg,
            client,
            requests: 0,
            shared_requests: None,
            blocks: 0,
            pending_backoff_ms: 0,
            surface_header: None,
            surface_override: None,
            session_cookies: None,
            relogins: 0,
            oob_hits: None,
        })
    }

    pub(crate) fn set_target(&mut self, url: Url, method: String, body: Option<BodyKind>) {
        self.cur_url = url;
        self.cur_method = method;
        self.cur_body = body;
    }

    pub(crate) fn fetch_page(&mut self, url: &Url) -> Result<String, String> {
        self.fetch_page_with_headers(url, None)
    }

    pub(crate) fn fetch_page_with_headers(
        &mut self,
        url: &Url,
        headers: Option<&[(String, String)]>,
    ) -> Result<String, String> {
        // SPA rendering via operator-supplied headless browser
        // command (e.g. chromium --headless --dump-dom {url}).
        // Only for HTML-ish pages, never for scripts/documents.
        if let Some(cmd) = &self.cfg.render_cmd {
            let lower = url.path.to_ascii_lowercase();
            let asset = [".js", ".json", ".xml", ".txt", ".css"]
                .iter()
                .any(|e| lower.ends_with(e));
            if !asset && headers.is_none() {
                self.requests += 1;
                if let Some(shared) = &self.shared_requests {
                    shared.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                let full = url_to_string(url);
                let command = cmd.replace("{url}", &format!("'{full}'"));
                let output = std::process::Command::new("sh")
                    .arg("-c")
                    .arg(&command)
                    .output()
                    .map_err(|e| format!("render command failed: {e}"))?;
                if output.status.success() && !output.stdout.is_empty() {
                    return Ok(String::from_utf8_lossy(&output.stdout).to_string());
                }
            }
        }
        let (resp, _) = self.fetch_parts_m(url_to_string(url), None, headers, "GET")?;
        Ok(resp.body)
    }

    /// Build (url, body, content-type) for baseline, a value override,
    /// or a duplicate probe.
    pub(crate) fn request_parts(
        &self,
        override_param: Option<(&TargetParam, &str)>,
        duplicate_param: Option<&TargetParam>,
        probe_param: Option<(&TargetParam, &ProbePayload)>,
    ) -> (String, Option<(String, String)>) {
        let mut query = self.cur_url.params.clone();
        if let Some((param, value)) = override_param {
            if let Location::Query(idx) = param.location {
                query[idx].1 = value.to_string();
            }
        }
        if let Some(param) = duplicate_param {
            if let Location::Query(_) = param.location {
                query.push((param.leaf.clone(), "__sqlhound_dup__".to_string()));
            }
        }
        if let Some((param, ProbePayload::ReplaceKey(key, value))) = probe_param {
            if let Location::Query(idx) = param.location {
                query[idx] = (key.clone(), value.clone());
            }
        }
        let mut path = self.cur_url.path.clone();
        if let Some((param, value)) = override_param {
            if let Location::Path(idx) = param.location {
                let mut segments: Vec<String> = path.split('/').map(|s| s.to_string()).collect();
                if idx < segments.len() {
                    segments[idx] = url_encode(value);
                    path = segments.join("/");
                }
            }
        }
        let mut url = format!(
            "{}://{}:{}{}",
            self.cur_url.scheme, self.cur_url.host, self.cur_url.port, path
        );
        if !query.is_empty() {
            url.push('?');
            url.push_str(&build_form_body(&query));
        }
        let body = match &self.cur_body {
            Some(BodyKind::GraphQL(envelope))
                if matches!(override_param, Some((param, _))
                    if matches!(param.location, Location::GraphQLInline(_, _))) =>
            {
                let (param, value) = override_param.unwrap();
                let Location::GraphQLInline(start, end) = param.location else {
                    unreachable!()
                };
                let mut mutated = envelope.clone();
                if let Some(query) = envelope.get("query").and_then(|q| q.as_str()) {
                    mutated["query"] =
                        Value::String(replace_graphql_inline(query, start, end, value));
                }
                Some((mutated.to_string(), "application/json".to_string()))
            }
            Some(BodyKind::Json(json)) | Some(BodyKind::GraphQL(json)) => {
                // Owned probe values so references below stay valid.
                let override_value: Option<Value> = match (override_param, probe_param) {
                    (Some((param, value)), _) if matches!(param.location, Location::Json(_)) => {
                        Some(Value::String(value.to_string()))
                    }
                    (_, Some((_, ProbePayload::JsonValue(v)))) => Some(v.clone()),
                    _ => None,
                };
                let ov = match (override_param, probe_param, &override_value) {
                    (Some((param, _)), _, Some(v)) => match &param.location {
                        Location::Json(path) => Some((path.as_slice(), v)),
                        _ => None,
                    },
                    (_, Some((param, ProbePayload::JsonValue(_))), Some(v)) => {
                        match &param.location {
                            Location::Json(path) => Some((path.as_slice(), v)),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                let dup_value = Value::String("__sqlhound_dup__".to_string());
                let insert = match (duplicate_param, probe_param) {
                    (Some(param), _) => match &param.location {
                        Location::Json(path) if !path.is_empty() => {
                            Some((&path[..path.len() - 1], param.leaf.as_str(), &dup_value))
                        }
                        _ => None,
                    },
                    (_, Some((param, ProbePayload::JsonSibling(key, value)))) => {
                        match &param.location {
                            Location::Json(path) if !path.is_empty() => {
                                Some((&path[..path.len() - 1], key.as_str(), value))
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                };
                Some((
                    build_json_body(json, ov, insert),
                    "application/json".to_string(),
                ))
            }
            Some(BodyKind::Form(params)) => {
                let mut form = params.clone();
                if let Some((param, value)) = override_param {
                    if let Location::Form(idx) = param.location {
                        form[idx].1 = value.to_string();
                    }
                }
                if let Some(param) = duplicate_param {
                    if let Location::Form(_) = param.location {
                        form.push((param.leaf.clone(), "__sqlhound_dup__".to_string()));
                    }
                }
                if let Some((param, ProbePayload::ReplaceKey(key, value))) = probe_param {
                    if let Location::Form(idx) = param.location {
                        form[idx] = (key.clone(), value.clone());
                    }
                }
                Some((
                    build_form_body(&form),
                    "application/x-www-form-urlencoded".to_string(),
                ))
            }
            Some(BodyKind::Multipart(params)) => {
                let mut form = params.clone();
                if let Some((param, value)) = override_param {
                    if let Location::Form(idx) = param.location {
                        form[idx].1 = value.to_string();
                    }
                }
                Some(build_multipart_body(&form))
            }
            Some(BodyKind::Xml(xml)) => {
                let mut body = xml.clone();
                if let Some((param, value)) = override_param {
                    if let Location::Xml(start, end) = param.location {
                        body.replace_range(start..end, &xml_escape(value));
                    }
                }
                Some((body, "application/xml".to_string()))
            }
            Some(BodyKind::Raw(raw, content_type)) => Some((raw.clone(), content_type.clone())),
            None => None,
        };
        (url, body)
    }

    pub(crate) fn fetch_parts(
        &mut self,
        url: String,
        body: Option<(String, String)>,
    ) -> Result<(Response, Fingerprint), String> {
        self.fetch_parts_h(url, body, None)
    }

    pub(crate) fn fetch_parts_h(
        &mut self,
        url: String,
        body: Option<(String, String)>,
        headers: Option<&[(String, String)]>,
    ) -> Result<(Response, Fingerprint), String> {
        let method = self.cur_method.clone();
        self.fetch_parts_m(url, body, headers, &method)
    }

    pub(crate) fn fetch_parts_m(
        &mut self,
        url: String,
        body: Option<(String, String)>,
        headers: Option<&[(String, String)]>,
        method_str: &str,
    ) -> Result<(Response, Fingerprint), String> {
        let (resp, fp) = self.fetch_parts_inner(url.clone(), body.clone(), headers, method_str)?;
        // Session expiry: one re-login and one retry, then give up.
        if resp.status == 401
            && self.cfg.login_url.is_some()
            && self.relogins < 3
            && self.relogin().is_ok()
        {
            return self.fetch_parts_inner(url, body, headers, method_str);
        }
        Ok((resp, fp))
    }

    /// Log in via --login-url/--login-data, harvesting CSRF hidden
    /// fields from the login page; stores the session cookie.
    pub(crate) fn relogin(&mut self) -> Result<(), String> {
        let login_url = self.cfg.login_url.clone().ok_or("no --login-url")?;
        let mut fields = parse_form_body(self.cfg.login_data.as_deref().unwrap_or(""));
        if let Ok(page) = self.client.get(&login_url).send() {
            if let Ok(html) = page.text() {
                for form in parse_forms(&html) {
                    for (name, value, _itype) in form.fields {
                        if is_csrf_field(&name) && !fields.iter().any(|(n, _)| n == &name) {
                            fields.push((name, value));
                        }
                    }
                }
            }
        }
        self.requests += 2;
        let resp = self
            .client
            .post(&login_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(build_form_body(&fields))
            .send()
            .map_err(|e| format!("login request failed: {e}"))?;
        let cookies: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next().map(|p| p.trim().to_string()))
            .collect();
        if cookies.is_empty() {
            return Err("login produced no session cookie".into());
        }
        self.session_cookies = Some(cookies.join("; "));
        self.relogins += 1;
        Ok(())
    }

    pub(crate) fn fetch_parts_inner(
        &mut self,
        url: String,
        body: Option<(String, String)>,
        headers: Option<&[(String, String)]>,
        method_str: &str,
    ) -> Result<(Response, Fingerprint), String> {
        let cap = self
            .cfg
            .budget
            .unwrap_or(if self.cfg.crawl || self.cfg.canary_graph {
                3000
            } else {
                300
            });
        let used = match &self.shared_requests {
            Some(shared) => shared.load(std::sync::atomic::Ordering::Relaxed),
            None => self.requests,
        };
        if used >= cap {
            return Err(format!("request cap reached ({cap})"));
        }
        if self.pending_backoff_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.pending_backoff_ms));
            self.pending_backoff_ms = 0;
        } else if self.requests > 0 && self.cfg.delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.cfg.delay_ms));
        }
        self.requests += 1;
        if let Some(shared) = &self.shared_requests {
            shared.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let start = Instant::now();
        let method = match method_str {
            "GET" => reqwest::Method::GET,
            "POST" => reqwest::Method::POST,
            "PUT" => reqwest::Method::PUT,
            "PATCH" => reqwest::Method::PATCH,
            "DELETE" => reqwest::Method::DELETE,
            "HEAD" => reqwest::Method::HEAD,
            _ if body.is_some() => reqwest::Method::POST,
            _ => reqwest::Method::GET,
        };
        let mut req = self.client.request(method, &url).header("Accept", "*/*");
        let base_headers = headers.unwrap_or(&self.cfg.headers);
        for (k, v) in base_headers {
            if let Some((surface_name, _)) = &self.surface_header {
                if k.eq_ignore_ascii_case(surface_name) {
                    continue;
                }
            }
            if self.session_cookies.is_some() && k.eq_ignore_ascii_case("cookie") {
                continue;
            }
            req = req.header(k, v);
        }
        if let Some(cookies) = &self.session_cookies {
            let surface_is_cookie = matches!(
                &self.surface_header,
                Some((name, _)) if name.eq_ignore_ascii_case("cookie")
            );
            if !surface_is_cookie {
                req = req.header("Cookie", cookies);
            }
        }
        if let Some((surface_name, baseline_value)) = &self.surface_header {
            let value = self
                .surface_override
                .clone()
                .unwrap_or_else(|| baseline_value.clone());
            req = req.header(surface_name, value);
        }
        if let Some((b, content_type)) = body {
            req = req.header("Content-Type", content_type).body(b);
        }
        let resp = req.send().map_err(|e| {
            let mut msg = format!("request to {url} failed: {e}");
            let mut src = std::error::Error::source(&e);
            while let Some(s) = src {
                msg.push_str(&format!(": {s}"));
                src = s.source();
            }
            msg
        })?;
        let status = resp.status().as_u16();
        let retry_after_ms = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .map(|secs| secs.saturating_mul(1000));
        let text = resp.text().unwrap_or_default();
        // Rate-limit backoff: a throttled scan that keeps firing at
        // full rate stays throttled. Back off exponentially (or by
        // Retry-After), capped, before the next request. Only
        // unambiguous signals count: a plain WAF 403 on a probe
        // payload is expected scanner traffic, and backing off on
        // every one would stall the scan.
        let lower = text.to_ascii_lowercase();
        let blocked = status == 429
            || (status == 403
                && (retry_after_ms.is_some()
                    || ["captcha", "too many requests", "rate limit exceeded"]
                        .iter()
                        .any(|w| lower.contains(w))));
        if blocked {
            self.blocks += 1;
            let exp = 500u64.saturating_mul(1 << self.blocks.min(4));
            self.pending_backoff_ms = retry_after_ms.unwrap_or(exp).min(10_000);
        }
        let r = Response {
            status,
            body: text,
            elapsed_ms: start.elapsed().as_millis(),
        };
        let fp = fingerprint(&r);
        Ok((r, fp))
    }

    /// Replayable curl for one parameter value (proof artifact).
    /// Sensitive header values are redacted: the artifact is meant
    /// to be pasted into a bug-bounty report, not to leak the
    /// operator's session. Header/cookie surfaces carry the tested
    /// value explicitly, since it is not in the URL or body.
    pub(crate) fn curl_for(&self, param: &TargetParam, value: &str) -> String {
        let (url, body) = self.request_parts(Some((param, value)), None, None);
        let mut cmd = format!("curl -s -X {} {}", self.cur_method, shell_quote(&url));
        let surface_header = match &param.location {
            Location::Header(name) => Some(name.as_str()),
            _ => None,
        };
        let surface_cookie = match &param.location {
            Location::Cookie(name) => Some(name.as_str()),
            _ => None,
        };
        for (k, v) in &self.cfg.headers {
            if surface_header.is_some_and(|n| k.eq_ignore_ascii_case(n)) {
                continue;
            }
            if surface_cookie.is_some() && k.eq_ignore_ascii_case("cookie") {
                continue;
            }
            if self.session_cookies.is_some() && k.eq_ignore_ascii_case("cookie") {
                continue;
            }
            let shown = if is_sensitive_header(k) {
                "<redacted>"
            } else {
                v.as_str()
            };
            cmd.push_str(&format!(" -H {}", shell_quote(&format!("{k}: {shown}"))));
        }
        if let Some(name) = surface_header {
            cmd.push_str(&format!(" -H {}", shell_quote(&format!("{name}: {value}"))));
        }
        if let Some(name) = surface_cookie {
            let cookie = proof_cookie_header(&self.cfg.headers, name, value);
            cmd.push_str(&format!(
                " -H {}",
                shell_quote(&format!("Cookie: {cookie}"))
            ));
        } else if self.session_cookies.is_some() {
            cmd.push_str(&format!(" -H {}", shell_quote("Cookie: <redacted>")));
        }
        if let Some((b, ct)) = body {
            cmd.push_str(&format!(
                " -H {} --data {}",
                shell_quote(&format!("Content-Type: {ct}")),
                shell_quote(&b)
            ));
        }
        cmd
    }

    pub(crate) fn fetch_baseline(&mut self) -> Result<(Response, Fingerprint), String> {
        let (url, body) = self.request_parts(None, None, None);
        self.fetch_parts(url, body)
    }

    pub(crate) fn fetch_baseline_h(
        &mut self,
        headers: Option<&[(String, String)]>,
    ) -> Result<(Response, Fingerprint), String> {
        let (url, body) = self.request_parts(None, None, None);
        self.fetch_parts_h(url, body, headers)
    }

    pub(crate) fn fetch_value(
        &mut self,
        param: &TargetParam,
        value: &str,
    ) -> Result<(Response, Fingerprint), String> {
        let tampered = tamper_value(value, &self.cfg.tamper);
        let value = tampered.as_str();
        match &param.location {
            Location::Header(_) => {
                self.surface_override = Some(value.to_string());
            }
            Location::Cookie(name) => {
                self.surface_override = Some(cookie_header_with(&self.cfg.headers, name, value));
            }
            _ => {}
        }
        let (url, body) = self.request_parts(Some((param, value)), None, None);
        let result = self.fetch_parts(url, body);
        self.surface_override = None;
        result
    }

    pub(crate) fn fetch_duplicate(
        &mut self,
        param: &TargetParam,
    ) -> Result<(Response, Fingerprint), String> {
        let (url, body) = self.request_parts(None, Some(param), None);
        self.fetch_parts(url, body)
    }

    pub(crate) fn fetch_probe(
        &mut self,
        param: &TargetParam,
        payload: &ProbePayload,
    ) -> Result<(Response, Fingerprint), String> {
        let (url, body) = self.request_parts(None, None, Some((param, payload)));
        self.fetch_parts(url, body)
    }

    pub(crate) fn oracle_evidence(
        &self,
        label: &str,
        baseline: &Fingerprint,
        true_sims: &[f64],
        false_sims: &[f64],
    ) -> Option<String> {
        let t_min = true_sims.iter().cloned().fold(1.0_f64, f64::min);
        let f_max = false_sims.iter().cloned().fold(0.0_f64, f64::max);
        let _ = baseline;
        // Strong divergence, or a smaller but consistent order-only gap
        // (same rows, different order) with true matching baseline closely.
        if oracle_confirmed(t_min, f_max) {
            Some(format!(
                "{label}: true~baseline (min sim {t_min:.2}), false diverges (max sim {f_max:.2}), {} A/B repetitions",
                self.cfg.repeats
            ))
        } else {
            None
        }
    }

    /// Validate an ORM operator/lookup pair with A/B/A/B repetition.
    pub(crate) fn boolean_pair_probe(
        &mut self,
        param: &TargetParam,
        baselines: &[Fingerprint],
        pair: &OrmPair,
        use_cluster: bool,
    ) -> Result<Option<String>, String> {
        let mut true_sims = Vec::new();
        let mut false_sims = Vec::new();
        for _ in 0..self.cfg.repeats {
            let (_, t) = self.fetch_probe(param, &pair.true_payload)?;
            let (_, f) = self.fetch_probe(param, &pair.false_payload)?;
            true_sims.push(oracle_sim(baselines, &t, use_cluster));
            false_sims.push(oracle_sim(baselines, &f, use_cluster));
        }
        Ok(self.oracle_evidence(pair.label, &baselines[0], &true_sims, &false_sims))
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    #[test]
    fn shell_quote_and_proof_redaction() {
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
        assert!(is_sensitive_header("Authorization"));
        assert!(is_sensitive_header("X-Api-Key"));
        assert!(!is_sensitive_header("User-Agent"));
        let headers = vec![(
            "Cookie".to_string(),
            "session=s3cr3t; pref=books".to_string(),
        )];
        let shown = proof_cookie_header(&headers, "pref", "books' AND '1'='1");
        assert_eq!(shown, "session=<redacted>; pref=books' AND '1'='1");
        assert!(!shown.contains("s3cr3t"));
    }
}
