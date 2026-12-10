//! Alternate identities (tenant B, admin trigger) built without ever
//! mixing base credentials into them.

use crate::prelude::*;

pub(crate) fn alternate_identity_headers(
    cfg: &Config,
    extra_headers: &[(String, String)],
    extra_cookies: &[String],
) -> Option<Vec<(String, String)>> {
    if extra_headers.is_empty() && extra_cookies.is_empty() {
        return None;
    }
    let mut headers: Vec<(String, String)> = cfg
        .headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("cookie") && !k.eq_ignore_ascii_case("authorization")
        })
        .cloned()
        .collect();
    headers.extend(extra_headers.iter().cloned());
    merge_cookies(&mut headers, extra_cookies);
    Some(headers)
}

pub(crate) fn tenant_b_identity_headers(cfg: &Config) -> Option<Vec<(String, String)>> {
    alternate_identity_headers(cfg, &cfg.tenant_b_headers, &cfg.tenant_b_cookies)
}

/// Trigger identity (e.g. admin) for second-order templates and the
/// canary graph. Base credentials are stripped, never mixed in.
pub(crate) fn trigger_identity_headers(cfg: &Config) -> Option<Vec<(String, String)>> {
    alternate_identity_headers(cfg, &cfg.trigger_headers, &cfg.trigger_cookies)
}

impl Scanner<'_> {
    /// Generalized multi-identity differential: fetch the target
    /// baseline under base and every named identity (base credentials
    /// stripped, never mixed), twice each. An identity whose view
    /// reproducibly diverges from base (cluster sim < 0.50) while
    /// base stays stable is reported: content seen by one identity
    /// and not another is the authorization surface to hunt next.
    pub(crate) fn scan_identity_differential(&mut self) -> Result<Finding, String> {
        let (url, body) = self.request_parts(None, None, None);
        let (_, base1) = self.fetch_parts_h(url.clone(), body.clone(), None)?;
        let (_, base2) = self.fetch_parts_h(url.clone(), body.clone(), None)?;
        let base_stable = similarity_cluster(&base1, &base2);
        let mut finding = Finding {
            param: "identities [differential]".to_string(),
            score: 0,
            evidence: vec![format!(
                "base view stable across repeats (cluster sim {base_stable:.2})"
            )],
            proof: vec![],
        };
        for (name, cookie) in self.cfg.identities.clone() {
            let headers = alternate_identity_headers(self.cfg, &[], &[cookie]).unwrap_or_default();
            let (_, view1) = self.fetch_parts_h(url.clone(), body.clone(), Some(&headers))?;
            let (_, view2) = self.fetch_parts_h(url.clone(), body.clone(), Some(&headers))?;
            let sim_base = similarity_cluster(&base1, &view1);
            let sim_self = similarity_cluster(&view1, &view2);
            if base_stable >= 0.85 && sim_self >= 0.85 && sim_base < 0.50 {
                finding.score = finding.score.max(70);
                finding.evidence.push(format!(
                    "identity {name} sees a different view than base (sim {sim_base:.2}, self-stable {sim_self:.2}, reproduced twice)"
                ));
            } else {
                finding.evidence.push(format!(
                    "identity {name} view matches base (sim {sim_base:.2})"
                ));
            }
        }
        Ok(finding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trigger_identity_strips_base_credentials() {
        let mut cfg = Config {
            url: Url {
                scheme: "http".into(),
                host: "127.0.0.1".into(),
                port: 18080,
                path: "/".into(),
                params: vec![],
            },
            method: "GET".into(),
            body: None,
            headers: vec![
                ("Cookie".into(), "session=user".into()),
                ("Authorization".into(), "Bearer user".into()),
                ("X-Trace".into(), "1".into()),
            ],
            cookies: vec![],
            insecure: false,
            only_param: None,
            authorized: false,
            orm_probes: false,
            header_probes: false,
            proxy: None,
            login_url: None,
            login_data: None,
            session_file: None,
            app_model: None,
            tamper: vec![],
            oob_listen: None,
            oob_host: None,
            render_cmd: None,
            orm_relations: vec![],
            orm_relation_root: vec![],
            cross_canaries: vec![],
            tenant_b_headers: vec![],
            tenant_b_cookies: vec![],
            second_order: None,
            allow_timing: false,
            extract: None,
            deep: false,
            threads: 1,
            delay_ms: 0,
            repeats: 2,
            out: None,
            json_output: false,
            quiet: false,
            verbose: false,
            color: None,
            crawl: true,
            crawl_depth: 2,
            crawl_max_pages: 50,
            canary_graph: true,
            api_discovery: false,
            trigger_headers: vec![],
            trigger_cookies: vec![],
            identities: vec![],
            command: CommandKind::Legacy,
        };
        // No trigger identity supplied: single-identity graph.
        assert!(trigger_identity_headers(&cfg).is_none());
        cfg.trigger_cookies = vec!["session=admin".into()];
        let headers = trigger_identity_headers(&cfg).unwrap();
        assert!(headers
            .iter()
            .any(|(k, v)| k == "Cookie" && v == "session=admin"));
        assert!(headers.iter().any(|(k, v)| k == "X-Trace" && v == "1"));
        // Base credentials are stripped, never mixed into the admin identity.
        assert!(!headers.iter().any(|(_, v)| v.contains("session=user")));
        assert!(!headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization")));
        // An explicit trigger Authorization replaces the base one.
        cfg.trigger_headers = vec![("Authorization".into(), "Bearer admin".into())];
        let headers = trigger_identity_headers(&cfg).unwrap();
        assert!(headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer admin"));
        assert!(!headers.iter().any(|(_, v)| v.contains("Bearer user")));
    }
}
