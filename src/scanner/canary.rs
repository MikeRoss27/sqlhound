//! Automatic canary graph: plant markers in POST forms, discover where
//! they resurface, confirm each store -> trigger edge.

use crate::prelude::*;

pub(crate) struct CanaryPlant {
    pub(crate) form: DiscoveredForm,
    pub(crate) field_idx: usize,
    pub(crate) field_name: String,
    pub(crate) marker: String,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum CanaryIdentity {
    Base,
    Trigger,
}

impl CanaryIdentity {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            CanaryIdentity::Base => "base",
            CanaryIdentity::Trigger => "trigger",
        }
    }
}

pub(crate) struct CanaryEdge {
    pub(crate) plant: usize,
    pub(crate) trigger: Url,
    pub(crate) identity: CanaryIdentity,
}

/// Only free-text fields are planted: never password/file/hidden/CSRF,
/// and never email/url/tel/number where a marker would fail validation
/// or mean something else. A missing type attribute defaults to text.
pub(crate) fn is_canary_plantable(name: &str, itype: &str) -> bool {
    matches!(itype, "text" | "textarea" | "") && !is_csrf_field(name)
}

/// Unique, recognizable, quote-free marker per planted field.
pub(crate) fn canary_marker(run_token: &str, idx: usize) -> String {
    format!("shcanary{run_token}f{idx}")
}

/// (form index, field index) store targets: POST forms only (never a
/// GET write), plantable fields only, capped to bound the writes.
pub(crate) fn canary_store_targets(
    forms: &[DiscoveredForm],
    only_param: Option<&str>,
    cap: usize,
) -> Vec<(usize, usize)> {
    let mut targets = Vec::new();
    for (form_idx, form) in forms.iter().enumerate() {
        if form.method != "POST" {
            continue;
        }
        let mut seen_names: HashSet<&str> = HashSet::new();
        for (field_idx, (name, _value, itype)) in form.fields.iter().enumerate() {
            if !is_canary_plantable(name, itype) || !seen_names.insert(name.as_str()) {
                continue;
            }
            if only_param.is_some_and(|only| only != name) {
                continue;
            }
            if targets.len() >= cap {
                return targets;
            }
            targets.push((form_idx, field_idx));
        }
    }
    targets
}

/// Form body for a plant: target field gets the marker/payload, every
/// other field keeps its page value (CSRF/hidden preserved verbatim);
/// empty non-sensitive fields get a plausible default so validation
/// that requires them does not reject the store.
pub(crate) fn build_plant_fields(
    form: &DiscoveredForm,
    field_idx: usize,
    value: &str,
) -> Vec<(String, String)> {
    form.fields
        .iter()
        .enumerate()
        .map(|(idx, (name, original, itype))| {
            let v = if idx == field_idx {
                value.to_string()
            } else if !original.is_empty()
                || matches!(itype.as_str(), "password" | "file" | "hidden")
            {
                original.clone()
            } else {
                default_field_value(name, original, itype)
            };
            (name.clone(), v)
        })
        .collect()
}

/// Store -> trigger edges from a re-crawl. The form's own page is
/// excluded: a marker there is indistinguishable from an immediate
/// re-echo / prefilled value, and the useful signal is resurfacing on
/// another page. Edges are deduplicated per plant + trigger signature.
pub(crate) fn extract_canary_edges(
    plants: &[CanaryPlant],
    pages: &[(Url, String)],
    identity: CanaryIdentity,
) -> Vec<CanaryEdge> {
    let mut edges = Vec::new();
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    for (plant_idx, plant) in plants.iter().enumerate() {
        for (page, body) in pages {
            if url_key(page) == url_key(&plant.form.page) {
                continue;
            }
            if body.contains(&plant.marker) && seen.insert((plant_idx, url_key(page))) {
                edges.push(CanaryEdge {
                    plant: plant_idx,
                    trigger: page.clone(),
                    identity,
                });
            }
        }
    }
    edges
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum CanaryVerdict {
    Confirmed,
    Possible,
    NoOracle,
    Inconclusive,
}

/// Matrix verdict over per-repeat (benign, true, false) marker presence
/// on the trigger, plus the final error-variant differential.
/// Confirmed needs benign+true present and false absent every repeat;
/// a false marker that resurfaces is literal handling (no oracle);
/// a benign marker that never resurfaces makes the edge inconclusive.
pub(crate) fn canary_matrix_verdict(
    observations: &[(bool, bool, bool)],
    error_diff: bool,
) -> (CanaryVerdict, i32) {
    if observations.is_empty() || !observations.iter().all(|(b, _, _)| *b) {
        return (CanaryVerdict::Inconclusive, 0);
    }
    let true_all = observations.iter().all(|(_, t, _)| *t);
    let false_any = observations.iter().any(|(_, _, f)| *f);
    if true_all && !false_any {
        (CanaryVerdict::Confirmed, if error_diff { 100 } else { 90 })
    } else if false_any {
        (CanaryVerdict::NoOracle, 0)
    } else if error_diff {
        (CanaryVerdict::Possible, 40)
    } else {
        (CanaryVerdict::Inconclusive, 0)
    }
}

impl<'a> Scanner<'a> {
    pub(crate) fn plant_canary(
        &mut self,
        form: &DiscoveredForm,
        field_idx: usize,
        value: &str,
    ) -> Result<Response, String> {
        let body = build_form_body(&build_plant_fields(form, field_idx, value));
        let (resp, _) = self.fetch_parts_m(
            url_to_string(&form.action),
            Some((body, "application/x-www-form-urlencoded".to_string())),
            None,
            "POST",
        )?;
        Ok(resp)
    }

    pub(crate) fn fetch_trigger(
        &mut self,
        url: &Url,
        headers: Option<&[(String, String)]>,
    ) -> Result<Response, String> {
        let (resp, _) = self.fetch_parts_m(url_to_string(url), None, headers, "GET")?;
        Ok(resp)
    }

    pub(crate) fn scan_canary_graph(
        &mut self,
        discovery: &CrawlOutcome,
    ) -> Result<Vec<Finding>, String> {
        const MAX_PLANTS: usize = 20;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let run_token = format!("{}x{}", std::process::id(), secs);
        let all_targets =
            canary_store_targets(&discovery.forms, self.cfg.only_param.as_deref(), usize::MAX);
        let targets =
            canary_store_targets(&discovery.forms, self.cfg.only_param.as_deref(), MAX_PLANTS);
        if targets.is_empty() {
            return Ok(vec![Finding {
                param: "canary-graph [no store]".to_string(),
                score: 0,
                evidence: vec![format!(
                    "crawl visited {} pages and {} forms, but found no POST text/textarea field to plant in (GET forms, password/file/hidden/CSRF fields are never planted)",
                    discovery.pages.len(),
                    discovery.forms.len(),
                )],
                proof: vec![],
            }]);
        }

        // 1) Plant one benign marker per store field.
        let mut plants: Vec<CanaryPlant> = Vec::new();
        let mut plant_statuses: Vec<u16> = Vec::new();
        for (idx, (form_idx, field_idx)) in targets.iter().enumerate() {
            let form = discovery.forms[*form_idx].clone();
            let marker = canary_marker(&run_token, idx);
            let resp = self.plant_canary(&form, *field_idx, &marker)?;
            plant_statuses.push(resp.status);
            plants.push(CanaryPlant {
                field_name: form.fields[*field_idx].0.clone(),
                form,
                field_idx: *field_idx,
                marker,
            });
        }

        // 2) Re-crawl same-origin pages under each identity and build
        // store -> trigger edges. The alternate trigger identity (admin)
        // discovers pages the base identity cannot see; the same trigger
        // page under both identities is two edges, because the oracle
        // can differ per identity.
        let cfg: &'a Config = self.cfg;
        let trigger_headers = trigger_identity_headers(cfg);
        let multi_identity = trigger_headers.is_some();
        type IdentityHeaders = Option<Vec<(String, String)>>;
        let mut identities: Vec<(CanaryIdentity, IdentityHeaders)> =
            vec![(CanaryIdentity::Base, None)];
        if let Some(headers) = &trigger_headers {
            identities.push((CanaryIdentity::Trigger, Some(headers.clone())));
        }
        let mut edges: Vec<CanaryEdge> = Vec::new();
        let mut recrawled_pages = 0usize;
        // Same plant + trigger page with a byte-identical body under the
        // alternate identity is the same surface: skip the duplicate
        // confirmation. A different body keeps both edges, because the
        // oracle can differ per identity.
        let mut seen_edge_bodies: std::collections::HashMap<(usize, String), String> =
            std::collections::HashMap::new();
        let mut skipped_duplicate_edges = 0usize;
        for (identity, headers) in &identities {
            let recrawl = crawl_with_headers(self, cfg, headers.as_deref());
            recrawled_pages += recrawl.pages.len();
            for edge in extract_canary_edges(&plants, &recrawl.pages, *identity) {
                let body = recrawl
                    .pages
                    .iter()
                    .find(|(page, _)| url_key(page) == url_key(&edge.trigger))
                    .map(|(_, body)| body.clone())
                    .unwrap_or_default();
                let key = (edge.plant, url_key(&edge.trigger));
                if seen_edge_bodies.get(&key) == Some(&body) {
                    skipped_duplicate_edges += 1;
                    continue;
                }
                seen_edge_bodies.insert(key, body);
                edges.push(edge);
            }
        }
        if edges.is_empty() {
            let mut evidence = vec![format!(
                "planted {} marker(s) in POST form fields, re-crawled {} pages under {} identit{}: no marker resurfaced outside its form page (trigger may need {}, pagination, JS rendering, or the value is not stored)",
                plants.len(),
                recrawled_pages,
                identities.len(),
                if identities.len() == 1 { "y" } else { "ies" },
                if multi_identity { "yet another identity" } else { "another identity (--so-trigger-cookie/header)" },
            )];
            for (plant, status) in plants.iter().zip(&plant_statuses) {
                evidence.push(format!(
                    "store POST {} field '{}' (form on {}): marker {}, store status {}",
                    plant.form.action.path,
                    plant.field_name,
                    plant.form.page.path,
                    plant.marker,
                    status,
                ));
            }
            if all_targets.len() > targets.len() {
                evidence.push(format!(
                    "plant cap reached: {} of {} store fields planted",
                    targets.len(),
                    all_targets.len(),
                ));
            }
            return Ok(vec![Finding {
                param: "canary-graph [no edge]".to_string(),
                score: 0,
                evidence,
                proof: vec![],
            }]);
        }

        // 3) Confirmation matrix per edge. Benign/true/false repeats for
        // every edge run first; error variants are planted last, once,
        // because a stored quote can poison a shared listing page for
        // every later fetch (accumulation).
        struct EdgeResult {
            observations: Vec<(bool, bool, bool)>,
            benign_status: u16,
            evidence: Vec<String>,
            requests: usize,
        }
        let mut results: Vec<EdgeResult> = Vec::new();
        for (edge_idx, edge) in edges.iter().enumerate() {
            let plant = &plants[edge.plant];
            let requests_before = self.requests;
            let mut evidence = vec![format!(
                "edge: store POST {} field '{}' (form on {}, base identity) -> trigger GET {} as {} identity; discovery marker {} resurfaced on the trigger",
                plant.form.action.path, plant.field_name, plant.form.page.path,
                edge.trigger.path, edge.identity.label(), plant.marker,
            )];
            if plant_statuses[edge.plant] >= 400 {
                evidence.push(format!(
                    "discovery store returned status {} (marker still resurfaced)",
                    plant_statuses[edge.plant]
                ));
            }
            let mut observations = Vec::new();
            let mut benign_status = 0u16;
            for repeat in 0..self.cfg.repeats {
                let base = format!("shcanary{run_token}e{edge_idx}r{repeat}");
                let variants = second_order_variants(&base);
                let mut presence = [false; 3];
                for (slot, (label, canary, payload)) in variants.iter().take(3).enumerate() {
                    self.plant_canary(&plant.form, plant.field_idx, payload)?;
                    let trigger = self.fetch_trigger(
                        &edge.trigger,
                        match edge.identity {
                            CanaryIdentity::Base => None,
                            CanaryIdentity::Trigger => trigger_headers.as_deref(),
                        },
                    )?;
                    if *label == "benign" {
                        benign_status = trigger.status;
                    }
                    presence[slot] = trigger.body.contains(canary.as_str());
                }
                observations.push((presence[0], presence[1], presence[2]));
                evidence.push(format!(
                    "repeat {repeat}: benign marker {}, true marker {}, false marker {}",
                    presence[0], presence[1], presence[2],
                ));
            }
            results.push(EdgeResult {
                observations,
                benign_status,
                evidence,
                requests: self.requests - requests_before,
            });
        }
        // Error phase, after every benign/true/false repeat.
        let mut findings = Vec::new();
        for (edge_idx, (edge, mut result)) in edges.iter().zip(results).enumerate() {
            let plant = &plants[edge.plant];
            let requests_before = self.requests;
            let base = format!("shcanary{run_token}e{edge_idx}err");
            let variants = second_order_variants(&base);
            let (_, error_canary, error_payload) = &variants[3];
            self.plant_canary(&plant.form, plant.field_idx, error_payload)?;
            let trigger = self.fetch_trigger(
                &edge.trigger,
                match edge.identity {
                    CanaryIdentity::Base => None,
                    CanaryIdentity::Trigger => trigger_headers.as_deref(),
                },
            )?;
            let error_diff =
                sql_error(&trigger.body).is_some() || trigger.status != result.benign_status;
            result.evidence.push(format!(
                "error variant (planted last): marker {}, trigger status {} vs benign {}, SQL error differential {}",
                trigger.body.contains(error_canary.as_str()),
                trigger.status, result.benign_status, error_diff,
            ));
            let (verdict_kind, score) = canary_matrix_verdict(&result.observations, error_diff);
            result.evidence.push(match verdict_kind {
                CanaryVerdict::Confirmed =>
                    "CANARY-GRAPH CONFIRMED second-order: stored true payload keeps the record on the trigger, stored false payload removes it, reproducibly".to_string(),
                CanaryVerdict::Possible =>
                    "canary-graph possible: stored quote breaks the trigger query, but the boolean oracle did not validate".to_string(),
                CanaryVerdict::NoOracle =>
                    "stored data reaches the trigger but no second-order oracle: false payload still returns the record (literal handling)".to_string(),
                CanaryVerdict::Inconclusive =>
                    "canary-graph inconclusive: benign canary did not reliably reach the trigger response".to_string(),
            });
            result.requests += self.requests - requests_before;
            result
                .evidence
                .push(format!("requests used for this edge: {}", result.requests));
            findings.push(Finding {
                param: if multi_identity {
                    format!(
                        "canary-graph {} [POST {} -> GET {} as {}]",
                        plant.field_name,
                        plant.form.action.path,
                        edge.trigger.path,
                        edge.identity.label()
                    )
                } else {
                    format!(
                        "canary-graph {} [POST {} -> GET {}]",
                        plant.field_name, plant.form.action.path, edge.trigger.path
                    )
                },
                score,
                evidence: result.evidence,
                proof: vec![],
            });
        }
        let plants_with_edges: HashSet<usize> = edges.iter().map(|e| e.plant).collect();
        findings[0].evidence.push(format!(
            "graph: {} marker(s) planted, {} edge(s) confirmed-tested, {} plant(s) without edge, {} pages re-crawled under {} identit{}",
            plants.len(),
            edges.len(),
            plants.len() - plants_with_edges.len(),
            recrawled_pages,
            identities.len(),
            if identities.len() == 1 { "y" } else { "ies" },
        ));
        if skipped_duplicate_edges > 0 {
            findings[0].evidence.push(format!(
                "identity dedup: {} duplicate edge(s) skipped (identical trigger body under the alternate identity)",
                skipped_duplicate_edges
            ));
        }
        if all_targets.len() > targets.len() {
            findings[0].evidence.push(format!(
                "plant cap reached: {} of {} store fields planted",
                targets.len(),
                all_targets.len(),
            ));
        }
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_markers_targets_and_plant_fields() {
        let a = canary_marker("123x456", 0);
        let b = canary_marker("123x456", 1);
        assert!(a.starts_with("shcanary") && b.starts_with("shcanary"));
        assert_ne!(a, b);
        assert!(!a.contains('\'') && !a.contains('"'));

        let form = |method: &str, fields: Vec<(&str, &str, &str)>| DiscoveredForm {
            page: parse_url("http://127.0.0.1:18080/profile").unwrap(),
            action: parse_url("http://127.0.0.1:18080/profile").unwrap(),
            method: method.into(),
            fields: fields
                .into_iter()
                .map(|(n, v, t)| (n.into(), v.into(), t.into()))
                .collect(),
        };
        let forms = vec![
            form(
                "POST",
                vec![
                    ("csrf_token", "tok", "hidden"),
                    ("name", "", "text"),
                    ("bio", "", "textarea"),
                    ("password", "", "password"),
                    ("avatar", "", "file"),
                    ("email", "", "email"),
                    ("name", "", "text"),
                ],
            ),
            // GET forms are never planted (no GET writes).
            form("GET", vec![("q", "books", "text")]),
        ];
        assert_eq!(canary_store_targets(&forms, None, 20), vec![(0, 1), (0, 2)]);
        assert_eq!(canary_store_targets(&forms, Some("bio"), 20), vec![(0, 2)]);
        assert_eq!(canary_store_targets(&forms, None, 1).len(), 1);
        assert!(!is_canary_plantable("csrf_token", "text"));
        assert!(!is_canary_plantable("x", "hidden"));

        let planted = build_plant_fields(&forms[0], 1, &a);
        assert_eq!(planted[0], ("csrf_token".into(), "tok".into()));
        assert_eq!(planted[1], ("name".into(), a.clone()));
        assert_eq!(planted[3].1, ""); // password left empty
    }

    #[test]
    fn canary_edges_exclude_source_page_and_dedup() {
        let form = DiscoveredForm {
            page: parse_url("http://127.0.0.1:18080/profile").unwrap(),
            action: parse_url("http://127.0.0.1:18080/profile").unwrap(),
            method: "POST".into(),
            fields: vec![("name".into(), "".into(), "text".into())],
        };
        let plants = vec![CanaryPlant {
            form,
            field_idx: 0,
            field_name: "name".into(),
            marker: "shcanarytestf0".into(),
        }];
        let page = |path: &str, body: &str| {
            (
                parse_url(&format!("http://127.0.0.1:18080{path}")).unwrap(),
                body.to_string(),
            )
        };
        let pages = vec![
            // Immediate re-echo on the form page: not an edge.
            page("/profile", "hello shcanarytestf0"),
            page("/admin/report-page", "rows: shcanarytestf0"),
            // Same trigger signature again: deduplicated.
            page("/admin/report-page", "rows: shcanarytestf0"),
            page("/catalog", "nothing here"),
        ];
        let edges = extract_canary_edges(&plants, &pages, CanaryIdentity::Base);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].trigger.path, "/admin/report-page");
        assert_eq!(edges[0].identity, CanaryIdentity::Base);
        assert!(extract_canary_edges(&plants, &pages[..1], CanaryIdentity::Base).is_empty());
        // The same trigger page under the alternate identity is a second
        // edge: the oracle can differ per identity.
        let admin_pages = vec![page("/admin/private-report-page", "rows: shcanarytestf0")];
        let admin_edges = extract_canary_edges(&plants, &admin_pages, CanaryIdentity::Trigger);
        assert_eq!(admin_edges.len(), 1);
        assert_eq!(admin_edges[0].identity, CanaryIdentity::Trigger);
        assert_eq!(admin_edges[0].identity.label(), "trigger");
    }

    #[test]
    fn canary_matrix_verdicts() {
        // Confirmed, with and without the error differential.
        assert_eq!(
            canary_matrix_verdict(&[(true, true, false), (true, true, false)], true),
            (CanaryVerdict::Confirmed, 100)
        );
        assert_eq!(
            canary_matrix_verdict(&[(true, true, false)], false),
            (CanaryVerdict::Confirmed, 90)
        );
        // Everything resurfaces literally: no oracle.
        assert_eq!(
            canary_matrix_verdict(&[(true, true, true), (true, true, true)], false),
            (CanaryVerdict::NoOracle, 0)
        );
        // Benign never reaches the trigger: inconclusive.
        assert_eq!(
            canary_matrix_verdict(&[(false, false, false)], true),
            (CanaryVerdict::Inconclusive, 0)
        );
        assert_eq!(
            canary_matrix_verdict(&[], true),
            (CanaryVerdict::Inconclusive, 0)
        );
        // Quote breaks the trigger but boolean oracle unvalidated.
        assert_eq!(
            canary_matrix_verdict(&[(true, false, false)], true),
            (CanaryVerdict::Possible, 40)
        );
        // One repeat where false resurfaces kills confirmation.
        assert_eq!(
            canary_matrix_verdict(&[(true, true, false), (true, true, true)], true).0,
            CanaryVerdict::NoOracle
        );
    }
}
