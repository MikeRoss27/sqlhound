//! Second-order stored-payload matrix from operator templates.

use crate::prelude::*;

pub(crate) fn validate_second_order_templates(store: &str, trigger: &str) -> Result<(), String> {
    if !store.contains("{{payload}}") {
        return Err(
            "--so-store-file template must contain {{payload}} where the stored value goes".into(),
        );
    }
    if !trigger.contains("{{canary}}") {
        return Err("--so-trigger-file template must contain {{canary}} to scope the trigger to the stored record".into());
    }
    Ok(())
}

/// String-context second-order variants. Each variant gets its own canary
/// so the trigger can be scoped to exactly one stored record; the marker
/// is the canary itself, echoed by the trigger response.
pub(crate) fn second_order_variants(base: &str) -> Vec<(&'static str, String, String)> {
    vec![
        ("benign", format!("{base}a"), format!("{base}a")),
        ("true", format!("{base}b"), format!("{base}b' AND '1'='1")),
        ("false", format!("{base}c"), format!("{base}c' AND '1'='2")),
        ("error", format!("{base}d"), format!("{base}d'")),
    ]
}
/// Numeric stored-ID variants: the stored value is an ID later
/// interpolated unquoted. Canary is a distinct numeric token per
/// variant, echoed by the trigger.
pub(crate) fn second_order_id_variants(seed: u64) -> Vec<(&'static str, String, String)> {
    let base = 900_000_000 + (seed % 90_000_000);
    vec![
        ("benign", format!("{base}1"), format!("{base}1")),
        ("true", format!("{base}2"), format!("{base}2 AND 1=1")),
        ("false", format!("{base}3"), format!("{base}3 AND 1=2")),
        (
            "error",
            format!("{base}4"),
            format!("{base}4 AND (SELECT 1/0)"),
        ),
    ]
}
impl<'a> Scanner<'a> {
    pub(crate) fn fetch_template(
        &mut self,
        template: &str,
        substitutions: &[(&str, &str)],
        extra_headers: &[(String, String)],
        strip_identity: bool,
        scheme: Option<&str>,
    ) -> Result<(Response, Fingerprint), String> {
        let mut text = template.to_string();
        for (placeholder, value) in substitutions {
            text = text.replace(placeholder, value);
        }
        let raw = parse_raw_request(&text, scheme)?;
        let mut headers: Vec<(String, String)> = raw
            .headers
            .into_iter()
            .filter(|(k, _)| {
                !strip_identity
                    || (!k.eq_ignore_ascii_case("cookie")
                        && !k.eq_ignore_ascii_case("authorization"))
            })
            .collect();
        headers.extend(extra_headers.iter().cloned());
        merge_cookies(&mut headers, &[]);
        let mut url = format!(
            "{}://{}:{}{}",
            raw.url.scheme, raw.url.host, raw.url.port, raw.url.path
        );
        if !raw.url.params.is_empty() {
            url.push('?');
            url.push_str(&build_form_body(&raw.url.params));
        }
        let body = match &raw.body {
            Some(BodyKind::Json(v)) | Some(BodyKind::GraphQL(v)) => {
                Some((v.to_string(), "application/json".to_string()))
            }
            Some(BodyKind::Form(params)) => Some((
                build_form_body(params),
                "application/x-www-form-urlencoded".to_string(),
            )),
            Some(BodyKind::Multipart(params)) => Some(build_multipart_body(params)),
            Some(BodyKind::Xml(xml)) => Some((xml.clone(), "application/xml".to_string())),
            Some(BodyKind::Raw(raw_body, ct)) => Some((raw_body.clone(), ct.clone())),
            None => None,
        };
        self.fetch_parts_m(url, body, Some(&headers), &raw.method)
    }

    pub(crate) fn scan_second_order(&mut self) -> Result<Finding, String> {
        let so = self
            .cfg
            .second_order
            .as_ref()
            .ok_or("second-order not configured")?;
        let store_template = so.store_template.clone();
        let trigger_template = so.trigger_template.clone();
        let scheme = so.scheme.clone();
        let wait_ms = so.wait_ms;
        let poll = so.poll;
        // Trigger identity: explicit trigger headers/cookies replace the
        // store identity; otherwise both sides share cfg headers.
        let trigger_identity = trigger_identity_headers(self.cfg);
        let store_headers = self.cfg.headers.clone();
        let trigger_headers = trigger_identity
            .clone()
            .unwrap_or_else(|| self.cfg.headers.clone());
        let strip_trigger = trigger_identity.is_some();

        let mut finding = Finding {
            param: "second-order [store->trigger]".to_string(),
            ..Default::default()
        };
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut benign_marker_all = true;
        let mut true_marker_all = true;
        let mut false_marker_any = false;
        let mut error_diff_all = true;
        let mut true_sim_min = 1.0_f64;
        let mut false_sim_max = 0.0_f64;
        for repeat in 0..self.cfg.repeats {
            let base = format!("sh{}x{}r{}", std::process::id(), secs, repeat);
            let mut results: Vec<(&str, String, Response, Fingerprint)> = Vec::new();
            let variants = if self.cfg.so_id {
                second_order_id_variants(secs + repeat as u64)
            } else {
                second_order_variants(&base)
            };
            for (label, canary, payload) in variants {
                let (store_resp, _) = self.fetch_template(
                    &store_template,
                    &[("{{payload}}", payload.as_str())],
                    &store_headers,
                    false,
                    scheme.as_deref(),
                )?;
                if store_resp.status >= 400 {
                    finding.evidence.push(format!(
                        "repeat {repeat} {label}: store returned status {}",
                        store_resp.status
                    ));
                }
                if wait_ms > 0 {
                    std::thread::sleep(Duration::from_millis(wait_ms));
                }
                // Poll the trigger while waiting for the marker on the
                // variants that should produce one (async jobs).
                let expect_marker = label == "benign" || label == "true";
                let mut trigger_result = None;
                for attempt in 0..poll {
                    let result = self.fetch_template(
                        &trigger_template,
                        &[("{{canary}}", canary.as_str())],
                        &trigger_headers,
                        strip_trigger,
                        scheme.as_deref(),
                    )?;
                    let found = result.0.body.contains(&canary);
                    trigger_result = Some(result);
                    if !expect_marker || found || attempt + 1 == poll {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(self.cfg.delay_ms.max(100)));
                }
                let (resp, _) = trigger_result.unwrap();
                // Normalize the canary token itself out of the fingerprint
                // so benign/true responses compare on structure, not on
                // the distinct marker values.
                let fp = fingerprint(&Response {
                    status: resp.status,
                    body: resp.body.replace(&canary, "shcanary"),
                    elapsed_ms: resp.elapsed_ms,
                });
                results.push((label, canary, resp, fp));
            }
            let get = |label: &str| results.iter().find(|(l, _, _, _)| *l == label).unwrap();
            let benign = get("benign");
            let true_r = get("true");
            let false_r = get("false");
            let error_r = get("error");
            benign_marker_all &= benign.2.body.contains(&benign.1);
            true_marker_all &= true_r.2.body.contains(&true_r.1);
            false_marker_any |= false_r.2.body.contains(&false_r.1);
            let error_diff =
                sql_error(&error_r.2.body).is_some() || error_r.2.status != benign.2.status;
            error_diff_all &= error_diff;
            true_sim_min = true_sim_min.min(similarity(&benign.3, &true_r.3));
            false_sim_max = false_sim_max.max(similarity(&benign.3, &false_r.3));
            finding.evidence.push(format!(
                "repeat {repeat}: benign marker {}, true marker {}, false marker {}, error differential {}, true~benign {:.2}, false~benign {:.2}",
                benign.2.body.contains(&benign.1),
                true_r.2.body.contains(&true_r.1),
                false_r.2.body.contains(&false_r.1),
                error_diff,
                similarity(&benign.3, &true_r.3),
                similarity(&benign.3, &false_r.3),
            ));
        }
        if !benign_marker_all {
            finding.evidence.push(
                "second-order inconclusive: benign canary never reached the trigger response (wrong trigger, async beyond poll, or marker not echoed)".to_string(),
            );
        } else if true_marker_all && !false_marker_any && true_sim_min >= 0.70 {
            finding.score = if error_diff_all { 100 } else { 90 };
            finding.evidence.push(
                "SECOND-ORDER CONFIRMED: stored true payload keeps the record in the trigger result, stored false payload removes it, reproducibly".to_string(),
            );
        } else if error_diff_all && !false_marker_any {
            finding.score = 40;
            finding.evidence.push(
                "second-order possible: stored quote breaks the trigger query, but the boolean oracle did not validate".to_string(),
            );
        } else {
            finding.evidence.push(
                "stored data reaches the trigger but no second-order oracle: false payload still returns the record (literal handling)".to_string(),
            );
        }
        Ok(finding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_order_variants_and_templates() {
        let variants = second_order_variants("sh123");
        assert_eq!(variants.len(), 4);
        assert_eq!(variants[0].1, "sh123a");
        assert_eq!(variants[1].2, "sh123b' AND '1'='1");
        assert_eq!(variants[2].2, "sh123c' AND '1'='2");
        assert_eq!(variants[3].2, "sh123d'");
        // Distinct canary per variant so triggers stay scoped.
        let canaries: std::collections::HashSet<&String> =
            variants.iter().map(|(_, c, _)| c).collect();
        assert_eq!(canaries.len(), 4);
        assert!(validate_second_order_templates(
            "POST /x HTTP/1.1\nHost: h\n\n{\"name\":\"{{payload}}\"}",
            "GET /y?owner={{canary}} HTTP/1.1\nHost: h\n\n",
        )
        .is_ok());
        assert!(validate_second_order_templates("POST /x", "GET /y?owner={{canary}}").is_err());
        assert!(validate_second_order_templates("{{payload}}", "GET /y").is_err());
    }
}
