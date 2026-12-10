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

pub(crate) struct Scanner<'a> {
    pub(crate) cfg: &'a Config,
    pub(crate) client: reqwest::blocking::Client,
    pub(crate) requests: usize,
    pub(crate) cur_url: Url,
    pub(crate) cur_method: String,
    pub(crate) cur_body: Option<BodyKind>,
}

impl<'a> Scanner<'a> {
    pub(crate) fn new(cfg: &'a Config) -> Result<Self, String> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .danger_accept_invalid_certs(cfg.insecure)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("sqlhound/1.7")
            .build()
            .map_err(|e| format!("HTTP client init failed: {e}"))?;
        Ok(Self {
            cur_url: cfg.url.clone(),
            cur_method: cfg.method.clone(),
            cur_body: cfg.body.clone(),
            cfg,
            client,
            requests: 0,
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
        let cap = if self.cfg.crawl || self.cfg.canary_graph {
            3000
        } else {
            300
        };
        if self.requests >= cap {
            return Err(format!("request cap reached ({cap})"));
        }
        if self.requests > 0 && self.cfg.delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.cfg.delay_ms));
        }
        self.requests += 1;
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
        for (k, v) in headers.unwrap_or(&self.cfg.headers) {
            req = req.header(k, v);
        }
        if let Some((b, content_type)) = body {
            req = req.header("Content-Type", content_type).body(b);
        }
        let resp = req
            .send()
            .map_err(|e| format!("request to {url} failed: {e}"))?;
        let status = resp.status().as_u16();
        let text = resp.text().unwrap_or_default();
        let r = Response {
            status,
            body: text,
            elapsed_ms: start.elapsed().as_millis(),
        };
        let fp = fingerprint(&r);
        Ok((r, fp))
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
        let (url, body) = self.request_parts(Some((param, value)), None, None);
        self.fetch_parts(url, body)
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
