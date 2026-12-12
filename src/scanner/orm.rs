//! ORM leak probes: operator/lookup dialects, relational filters and
//! cross-tenant canaries.

use crate::prelude::*;

#[derive(Debug, Clone)]
pub(crate) enum ProbePayload {
    /// Replace a JSON scalar with an operator object, e.g. {"$eq": "books"}.
    JsonValue(Value),
    /// Insert a sibling key next to a JSON field, e.g. "q__exact": "books".
    JsonSibling(String, Value),
    /// Replace a query/form key, e.g. q[$eq]=books or q__exact=books.
    ReplaceKey(String, String),
}

pub(crate) struct OrmPair {
    pub(crate) label: &'static str,
    pub(crate) true_payload: ProbePayload,
    pub(crate) false_payload: ProbePayload,
}

pub(crate) fn operator_object(op: &str, value: &str) -> Value {
    let mut map = serde_json::Map::new();
    map.insert(op.to_string(), Value::String(value.to_string()));
    Value::Object(map)
}

/// ORM leak probe pairs. Each pair is an oracle: the true payload should
/// reproduce the baseline, the false payload should diverge — but only if
/// the backend actually interprets the operator/lookup. A backend that
/// rejects structured values rejects both sides, so no pair validates.
pub(crate) fn orm_probe_pairs(param: &TargetParam) -> Vec<OrmPair> {
    const NOMATCH: &str = "__sqlhound_nomatch__";
    let v = param.value.as_str();
    let prefix: String = v.chars().take(3).collect();
    let prefix = if prefix.is_empty() {
        v
    } else {
        prefix.as_str()
    };
    let leaf = param.leaf.as_str();
    let mut pairs = Vec::new();
    match &param.location {
        Location::Json(path) => {
            pairs.push(OrmPair {
                label: "orm/operator-$eq",
                true_payload: ProbePayload::JsonValue(operator_object("$eq", v)),
                false_payload: ProbePayload::JsonValue(operator_object("$eq", NOMATCH)),
            });
            pairs.push(OrmPair {
                label: "orm/operator-$ne",
                true_payload: ProbePayload::JsonValue(operator_object("$ne", NOMATCH)),
                false_payload: ProbePayload::JsonValue(operator_object("$ne", v)),
            });
            pairs.push(OrmPair {
                label: "orm/operator-equals",
                true_payload: ProbePayload::JsonValue(operator_object("equals", v)),
                false_payload: ProbePayload::JsonValue(operator_object("equals", NOMATCH)),
            });
            pairs.push(OrmPair {
                label: "orm/operator-contains",
                true_payload: ProbePayload::JsonValue(operator_object("contains", prefix)),
                false_payload: ProbePayload::JsonValue(operator_object("contains", NOMATCH)),
            });
            pairs.push(OrmPair {
                label: "orm/operator-in",
                true_payload: ProbePayload::JsonValue({
                    let mut m = serde_json::Map::new();
                    m.insert(
                        "in".into(),
                        Value::Array(vec![Value::String(v.to_string())]),
                    );
                    Value::Object(m)
                }),
                false_payload: ProbePayload::JsonValue({
                    let mut m = serde_json::Map::new();
                    m.insert(
                        "in".into(),
                        Value::Array(vec![Value::String(NOMATCH.to_string())]),
                    );
                    Value::Object(m)
                }),
            });
            pairs.push(OrmPair {
                label: "orm/operator-not",
                true_payload: ProbePayload::JsonValue(operator_object("not", NOMATCH)),
                false_payload: ProbePayload::JsonValue(operator_object("not", v)),
            });
            // Root combinator passthrough: sibling OR:[{leaf:v}].
            if matches!(path.last(), Some(PathSeg::Key(_))) {
                let combinator = |val: &str| {
                    let mut inner = serde_json::Map::new();
                    inner.insert(leaf.to_string(), Value::String(val.to_string()));
                    Value::Array(vec![Value::Object(inner)])
                };
                pairs.push(OrmPair {
                    label: "orm/combinator-OR",
                    true_payload: ProbePayload::JsonSibling("OR".into(), combinator(v)),
                    false_payload: ProbePayload::JsonSibling("OR".into(), combinator(NOMATCH)),
                });
                // Sequelize JSON cast key: leaf::text interpreted.
                pairs.push(OrmPair {
                    label: "orm/cast-key",
                    true_payload: ProbePayload::JsonSibling(
                        format!("{leaf}::text"),
                        Value::String(v.to_string()),
                    ),
                    false_payload: ProbePayload::JsonSibling(
                        format!("{leaf}::text"),
                        Value::String(NOMATCH.to_string()),
                    ),
                });
            }
            // Lookup siblings only make sense next to a named field.
            if matches!(path.last(), Some(PathSeg::Key(_))) {
                pairs.push(OrmPair {
                    label: "orm/lookup-__exact",
                    true_payload: ProbePayload::JsonSibling(
                        format!("{leaf}__exact"),
                        Value::String(v.to_string()),
                    ),
                    false_payload: ProbePayload::JsonSibling(
                        format!("{leaf}__exact"),
                        Value::String(NOMATCH.to_string()),
                    ),
                });
                pairs.push(OrmPair {
                    label: "orm/lookup-__contains",
                    true_payload: ProbePayload::JsonSibling(
                        format!("{leaf}__contains"),
                        Value::String(prefix.to_string()),
                    ),
                    false_payload: ProbePayload::JsonSibling(
                        format!("{leaf}__contains"),
                        Value::String(NOMATCH.to_string()),
                    ),
                });
            }
        }
        Location::GraphQLInline(_, _)
        | Location::Path(_)
        | Location::Header(_)
        | Location::Cookie(_)
        | Location::Xml(_, _) => {
            // A typed GraphQL argument cannot become an operator object
            // without changing the document shape; no ORM pairs here.
        }
        Location::Query(_) | Location::Form(_) => {
            let key = param.name.as_str();
            if ["or", "filter", "select", "order"].contains(&key) {
                pairs.push(OrmPair {
                    label: "filter/postgrest-or",
                    true_payload: ProbePayload::ReplaceKey(key.to_string(), format!("{v},id.lt.0")),
                    false_payload: ProbePayload::ReplaceKey(
                        key.to_string(),
                        format!("{v},id.gt.0"),
                    ),
                });
            }
            pairs.push(OrmPair {
                label: "orm/operator-$eq",
                true_payload: ProbePayload::ReplaceKey(format!("{key}[$eq]"), v.to_string()),
                false_payload: ProbePayload::ReplaceKey(format!("{key}[$eq]"), NOMATCH.to_string()),
            });
            pairs.push(OrmPair {
                label: "orm/operator-$ne",
                true_payload: ProbePayload::ReplaceKey(format!("{key}[$ne]"), NOMATCH.to_string()),
                false_payload: ProbePayload::ReplaceKey(format!("{key}[$ne]"), v.to_string()),
            });
            pairs.push(OrmPair {
                label: "orm/lookup-__exact",
                true_payload: ProbePayload::ReplaceKey(format!("{key}__exact"), v.to_string()),
                false_payload: ProbePayload::ReplaceKey(
                    format!("{key}__exact"),
                    NOMATCH.to_string(),
                ),
            });
            pairs.push(OrmPair {
                label: "orm/lookup-__contains",
                true_payload: ProbePayload::ReplaceKey(
                    format!("{key}__contains"),
                    prefix.to_string(),
                ),
                false_payload: ProbePayload::ReplaceKey(
                    format!("{key}__contains"),
                    NOMATCH.to_string(),
                ),
            });
        }
    }
    pairs
}

/// A relational ORM target supplied by the operator: a relation path and a
/// known canary value from their own test account. The scanner never guesses
/// relation names or values; it only checks whether filtering through the
/// relation is interpreted at all.
#[derive(Debug, Clone)]
pub(crate) struct RelationSpec {
    pub(crate) path: Vec<String>,
    pub(crate) value: String,
}

impl RelationSpec {
    pub(crate) fn display(&self) -> String {
        self.path.join(".")
    }
}

pub(crate) fn parse_relation_spec(s: &str) -> Result<RelationSpec, String> {
    let (path_s, value) = s
        .split_once('=')
        .ok_or("--orm-relation must look like customer.email=alice@example.test")?;
    let path: Vec<String> = path_s
        .split('.')
        .filter(|p| !p.is_empty())
        .map(|p| p.to_string())
        .collect();
    if path.len() < 2 {
        return Err("--orm-relation path needs at least relation.field".into());
    }
    if value.is_empty() {
        return Err("--orm-relation value must be a known canary value".into());
    }
    Ok(RelationSpec {
        path,
        value: value.to_string(),
    })
}

/// A cross-tenant canary must target a relation already declared with
/// --orm-relation (own canary), with a different value.
pub(crate) fn validate_cross_canaries(
    relations: &[RelationSpec],
    cross_canaries: &[RelationSpec],
) -> Result<(), String> {
    for cross in cross_canaries {
        match relations.iter().find(|r| r.path == cross.path) {
            None => {
                return Err(format!(
                    "--orm-cross-canary {} needs a matching --orm-relation with your own canary",
                    cross.display()
                ))
            }
            Some(own) if own.value == cross.value => {
                return Err(format!(
                    "--orm-cross-canary {} must differ from your own canary",
                    cross.display()
                ))
            }
            _ => {}
        }
    }
    Ok(())
}
#[derive(Debug, Clone)]
pub(crate) enum RelationPayload {
    /// Extra query/form key, e.g. customer__email__exact=alice@example.test
    ExtraKey(String, String),
    /// JSON fragment deep-merged at the relation root,
    /// e.g. {"customer":{"email":{"equals":"alice@example.test"}}}
    JsonFragment(Value),
    /// Single JSON key inserted at the relation root,
    /// e.g. "customer__email__exact": "alice@example.test"
    JsonKey(String, Value),
}

pub(crate) struct RelationPair {
    pub(crate) label: &'static str,
    pub(crate) true_payload: RelationPayload,
    pub(crate) false_payload: RelationPayload,
}

pub(crate) fn relation_fragment(path: &[String], leaf: Value) -> Value {
    let mut current = leaf;
    for seg in path.iter().rev() {
        let mut map = serde_json::Map::new();
        map.insert(seg.clone(), current);
        current = Value::Object(map);
    }
    current
}

pub(crate) fn relation_probe_pairs(spec: &RelationSpec, is_json: bool) -> Vec<RelationPair> {
    const NOMATCH: &str = "__sqlhound_nomatch__";
    let v = spec.value.as_str();
    let prefix: String = v.chars().take(3).collect();
    let prefix = if prefix.is_empty() {
        v
    } else {
        prefix.as_str()
    };
    let django = spec.path.join("__");
    let mut pairs = Vec::new();
    if is_json {
        pairs.push(RelationPair {
            label: "orm-relation/nested-equals",
            true_payload: RelationPayload::JsonFragment(relation_fragment(
                &spec.path,
                operator_object("equals", v),
            )),
            false_payload: RelationPayload::JsonFragment(relation_fragment(
                &spec.path,
                operator_object("equals", NOMATCH),
            )),
        });
        pairs.push(RelationPair {
            label: "orm-relation/nested-$eq",
            true_payload: RelationPayload::JsonFragment(relation_fragment(
                &spec.path,
                operator_object("$eq", v),
            )),
            false_payload: RelationPayload::JsonFragment(relation_fragment(
                &spec.path,
                operator_object("$eq", NOMATCH),
            )),
        });
        pairs.push(RelationPair {
            label: "orm-relation/nested-contains",
            true_payload: RelationPayload::JsonFragment(relation_fragment(
                &spec.path,
                operator_object("contains", prefix),
            )),
            false_payload: RelationPayload::JsonFragment(relation_fragment(
                &spec.path,
                operator_object("contains", NOMATCH),
            )),
        });
        pairs.push(RelationPair {
            label: "orm-relation/lookup-__exact",
            true_payload: RelationPayload::JsonKey(
                format!("{django}__exact"),
                Value::String(v.to_string()),
            ),
            false_payload: RelationPayload::JsonKey(
                format!("{django}__exact"),
                Value::String(NOMATCH.to_string()),
            ),
        });
        pairs.push(RelationPair {
            label: "orm-relation/lookup-__contains",
            true_payload: RelationPayload::JsonKey(
                format!("{django}__contains"),
                Value::String(prefix.to_string()),
            ),
            false_payload: RelationPayload::JsonKey(
                format!("{django}__contains"),
                Value::String(NOMATCH.to_string()),
            ),
        });
    } else {
        let bracket = {
            let mut key = spec.path[0].clone();
            for seg in &spec.path[1..] {
                key.push_str(&format!("[{seg}]"));
            }
            key
        };
        pairs.push(RelationPair {
            label: "orm-relation/lookup-__exact",
            true_payload: RelationPayload::ExtraKey(format!("{django}__exact"), v.to_string()),
            false_payload: RelationPayload::ExtraKey(
                format!("{django}__exact"),
                NOMATCH.to_string(),
            ),
        });
        pairs.push(RelationPair {
            label: "orm-relation/lookup-__contains",
            true_payload: RelationPayload::ExtraKey(
                format!("{django}__contains"),
                prefix.to_string(),
            ),
            false_payload: RelationPayload::ExtraKey(
                format!("{django}__contains"),
                NOMATCH.to_string(),
            ),
        });
        pairs.push(RelationPair {
            label: "orm-relation/bracket-$eq",
            true_payload: RelationPayload::ExtraKey(format!("{bracket}[$eq]"), v.to_string()),
            false_payload: RelationPayload::ExtraKey(
                format!("{bracket}[$eq]"),
                NOMATCH.to_string(),
            ),
        });
        pairs.push(RelationPair {
            label: "orm-relation/bracket-$ne",
            true_payload: RelationPayload::ExtraKey(format!("{bracket}[$ne]"), NOMATCH.to_string()),
            false_payload: RelationPayload::ExtraKey(format!("{bracket}[$ne]"), v.to_string()),
        });
    }
    pairs
}

pub(crate) fn deep_merge(base: &mut Value, fragment: Value) {
    match (base, fragment) {
        (Value::Object(base_map), Value::Object(frag_map)) => {
            for (k, v) in frag_map {
                match base_map.get_mut(&k) {
                    Some(existing) => deep_merge(existing, v),
                    None => {
                        base_map.insert(k, v);
                    }
                }
            }
        }
        (base, fragment) => *base = fragment,
    }
}

/// Navigate to (creating if needed) the object at a dotted root path.
pub(crate) fn json_root_mut<'a>(body: &'a mut Value, root: &[String]) -> &'a mut Value {
    let mut current = body;
    for seg in root {
        if !current.is_object() {
            *current = Value::Object(serde_json::Map::new());
        }
        current = current
            .as_object_mut()
            .unwrap()
            .entry(seg.clone())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
    }
    if !current.is_object() {
        *current = Value::Object(serde_json::Map::new());
    }
    current
}
impl<'a> Scanner<'a> {
    pub(crate) fn fetch_relation(
        &mut self,
        payload: &RelationPayload,
    ) -> Result<(Response, Fingerprint), String> {
        self.fetch_relation_h(payload, None)
    }

    pub(crate) fn fetch_relation_h(
        &mut self,
        payload: &RelationPayload,
        headers: Option<&[(String, String)]>,
    ) -> Result<(Response, Fingerprint), String> {
        let mut query = self.cur_url.params.clone();
        // GraphQL relation filters belong inside variables by default.
        let relation_root: Vec<String> = if matches!(self.cur_body, Some(BodyKind::GraphQL(_)))
            && self.cfg.orm_relation_root.is_empty()
        {
            vec!["variables".to_string()]
        } else {
            self.cfg.orm_relation_root.clone()
        };
        let body: Option<(String, String)> = match &self.cur_body {
            Some(BodyKind::Json(json)) | Some(BodyKind::GraphQL(json)) => {
                let mut merged = json.clone();
                match payload {
                    RelationPayload::JsonFragment(fragment) => {
                        let root = json_root_mut(&mut merged, &relation_root);
                        deep_merge(root, fragment.clone());
                    }
                    RelationPayload::JsonKey(key, value) => {
                        let root = json_root_mut(&mut merged, &relation_root);
                        root.as_object_mut()
                            .unwrap()
                            .insert(key.clone(), value.clone());
                    }
                    RelationPayload::ExtraKey(key, value) => {
                        query.push((key.clone(), value.clone()));
                    }
                }
                Some((merged.to_string(), "application/json".to_string()))
            }
            Some(BodyKind::Form(params)) => {
                let mut form = params.clone();
                if let RelationPayload::ExtraKey(key, value) = payload {
                    form.push((key.clone(), value.clone()));
                }
                Some((
                    build_form_body(&form),
                    "application/x-www-form-urlencoded".to_string(),
                ))
            }
            Some(BodyKind::Multipart(params)) => {
                let mut form = params.clone();
                if let RelationPayload::ExtraKey(key, value) = payload {
                    form.push((key.clone(), value.clone()));
                }
                Some(build_multipart_body(&form))
            }
            Some(BodyKind::Xml(xml)) => {
                if let RelationPayload::ExtraKey(key, value) = payload {
                    query.push((key.clone(), value.clone()));
                }
                Some((xml.clone(), "application/xml".to_string()))
            }
            Some(BodyKind::Raw(raw, content_type)) => {
                if let RelationPayload::ExtraKey(key, value) = payload {
                    query.push((key.clone(), value.clone()));
                }
                Some((raw.clone(), content_type.clone()))
            }
            None => {
                if let RelationPayload::ExtraKey(key, value) = payload {
                    query.push((key.clone(), value.clone()));
                }
                None
            }
        };
        let mut url = format!(
            "{}://{}:{}{}",
            self.cur_url.scheme, self.cur_url.host, self.cur_url.port, self.cur_url.path
        );
        if !query.is_empty() {
            url.push('?');
            url.push_str(&build_form_body(&query));
        }
        self.fetch_parts_h(url, body, headers)
    }

    pub(crate) fn scan_relation(&mut self, spec: &RelationSpec) -> Result<Finding, String> {
        let mut finding = Finding {
            param: format!("{} [relation]", spec.display()),
            ..Default::default()
        };
        let mut baselines = Vec::new();
        for _ in 0..3 {
            let (_, fp) = self.fetch_baseline()?;
            baselines.push(fp);
        }
        let baseline = baselines[0].clone();
        let (raw_stability, stability) = baseline_stability(&baselines);
        let _ = raw_stability;
        if stability < 0.85 {
            finding.evidence.push(format!(
                "baseline unstable (min sim {stability:.2}); relational oracle would be unreliable"
            ));
            return Ok(finding);
        }
        finding.evidence.push(format!(
            "baseline stable (status {}, {} bytes); canary value supplied by operator",
            baseline.status, baseline.len
        ));
        let is_json = matches!(
            self.cur_body,
            Some(BodyKind::Json(_)) | Some(BodyKind::GraphQL(_))
        );
        let mut relation_score = 0;
        for pair in relation_probe_pairs(spec, is_json) {
            let mut true_sims = Vec::new();
            let mut false_sims = Vec::new();
            for _ in 0..self.cfg.repeats {
                let (_, t) = self.fetch_relation(&pair.true_payload)?;
                let (_, f) = self.fetch_relation(&pair.false_payload)?;
                true_sims.push(nearest_baseline_sim(&baselines, &t));
                false_sims.push(nearest_baseline_sim(&baselines, &f));
            }
            if let Some(ev) = self.oracle_evidence(pair.label, &baseline, &true_sims, &false_sims) {
                relation_score += 35;
                finding.evidence.push(ev);
            }
        }
        if relation_score > 0 {
            finding.score += relation_score.min(70);
            finding.evidence.push(
                "orm relational leak: filtering through this relation is interpreted; verify with a second tenant whether the field should be filterable".to_string(),
            );
        }
        finding.score = finding.score.min(100);
        Ok(finding)
    }

    /// One side of the cross-tenant check: authenticated as the owner of
    /// `own`, filter through the relation by `cross` (the other tenant's
    /// canary). Confirmed only if the filter is interpreted (own matches
    /// baseline, nomatch empties), the cross response is reproducibly
    /// non-empty (diverges from nomatch), and it is not identical to the
    /// baseline (which would mean the filter is simply ignored).
    pub(crate) fn cross_tenant_side(
        &mut self,
        own: &RelationSpec,
        cross: &RelationSpec,
        headers: Option<&[(String, String)]>,
        label: &str,
    ) -> Result<(i32, Vec<String>), String> {
        let is_json = matches!(
            self.cur_body,
            Some(BodyKind::Json(_)) | Some(BodyKind::GraphQL(_))
        );
        let own_pair = relation_probe_pairs(own, is_json)
            .into_iter()
            .next()
            .unwrap();
        let cross_pair = relation_probe_pairs(cross, is_json)
            .into_iter()
            .next()
            .unwrap();
        let mut baselines = Vec::new();
        for _ in 0..3 {
            let (_, fp) = self.fetch_baseline_h(headers)?;
            baselines.push(fp);
        }
        let baseline = baselines[0].clone();
        let (raw_stability, stability) = baseline_stability(&baselines);
        let _ = raw_stability;
        if stability < 0.85 {
            return Ok((
                0,
                vec![format!(
                "{label}: baseline unstable (min sim {stability:.2}); cross-tenant check unreliable"
            )],
            ));
        }
        let mut own_min = 1.0_f64;
        let mut nomatch_max = 0.0_f64;
        let mut cross_vs_nomatch_max = 0.0_f64;
        let mut cross_vs_nomatch_min = 1.0_f64;
        let mut cross_vs_baseline_max = 0.0_f64;
        let mut cross_status_ok = true;
        for _ in 0..self.cfg.repeats {
            let (_, own_fp) = self.fetch_relation_h(&own_pair.true_payload, headers)?;
            let (_, nomatch_fp) = self.fetch_relation_h(&own_pair.false_payload, headers)?;
            let (_, cross_fp) = self.fetch_relation_h(&cross_pair.true_payload, headers)?;
            own_min = own_min.min(nearest_baseline_sim(&baselines, &own_fp));
            nomatch_max = nomatch_max.max(nearest_baseline_sim(&baselines, &nomatch_fp));
            let cvn = similarity(&cross_fp, &nomatch_fp);
            cross_vs_nomatch_max = cross_vs_nomatch_max.max(cvn);
            cross_vs_nomatch_min = cross_vs_nomatch_min.min(cvn);
            cross_vs_baseline_max =
                cross_vs_baseline_max.max(nearest_baseline_sim(&baselines, &cross_fp));
            cross_status_ok &= cross_fp.status == baseline.status;
        }
        let interpreted = own_min >= 0.85 && nomatch_max <= 0.70;
        let metrics = format!(
            "own~baseline {own_min:.2}, nomatch~baseline {nomatch_max:.2}, cross~nomatch {cross_vs_nomatch_max:.2}, cross~baseline {cross_vs_baseline_max:.2}, {} repetitions",
            self.cfg.repeats
        );
        if interpreted
            && cross_status_ok
            && cross_vs_nomatch_max <= 0.70
            && cross_vs_baseline_max < 0.97
        {
            Ok((90, vec![format!(
                "{label}: CROSS-TENANT CONFIRMED — filtering by the other tenant's canary returns a distinct non-empty result set ({metrics})"
            )]))
        } else if interpreted && cross_vs_nomatch_min >= 0.85 {
            Ok((30, vec![format!(
                "{label}: filter interpreted but tenant scope holds — cross canary returns the empty set ({metrics})"
            )]))
        } else {
            Ok((0, vec![format!(
                "{label}: cross-tenant inconclusive — filter ignored or response indistinguishable ({metrics})"
            )]))
        }
    }

    pub(crate) fn scan_cross_tenant(
        &mut self,
        own: &RelationSpec,
        cross: &RelationSpec,
    ) -> Result<Finding, String> {
        let mut finding = Finding {
            param: format!("{} [cross-tenant]", own.display()),
            ..Default::default()
        };
        let (score_a, evidence_a) =
            self.cross_tenant_side(own, cross, None, "tenant A identity")?;
        finding.score = finding.score.max(score_a);
        finding.evidence.extend(evidence_a);
        if let Some(headers_b) = tenant_b_identity_headers(self.cfg) {
            let (score_b, evidence_b) =
                self.cross_tenant_side(cross, own, Some(&headers_b), "tenant B identity")?;
            finding.score = finding.score.max(score_b);
            finding.evidence.extend(evidence_b);
        }
        Ok(finding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orm_probe_pairs_cover_dialects() {
        let json_param = TargetParam {
            name: "filter.q".into(),
            leaf: "q".into(),
            value: "books".into(),
            location: Location::Json(vec![
                PathSeg::Key("filter".into()),
                PathSeg::Key("q".into()),
            ]),
        };
        let pairs = orm_probe_pairs(&json_param);
        assert_eq!(pairs.len(), 10);
        assert!(pairs.iter().any(|p| p.label == "orm/operator-$eq"));
        assert!(pairs.iter().any(|p| p.label == "orm/operator-equals"));
        assert!(pairs.iter().any(|p| p.label == "orm/lookup-__contains"));

        let query_param = TargetParam {
            name: "q".into(),
            leaf: "q".into(),
            value: "books".into(),
            location: Location::Query(0),
        };
        let pairs = orm_probe_pairs(&query_param);
        assert_eq!(pairs.len(), 4);
        match &pairs[0].true_payload {
            ProbePayload::ReplaceKey(key, value) => {
                assert_eq!(key, "q[$eq]");
                assert_eq!(value, "books");
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[test]
    fn relation_spec_and_pairs() {
        let spec = parse_relation_spec("customer.email=alice@example.test").unwrap();
        assert_eq!(spec.display(), "customer.email");
        assert_eq!(spec.value, "alice@example.test");
        assert!(parse_relation_spec("email=alice@example.test").is_err());
        assert!(parse_relation_spec("customer.email=").is_err());

        let json_pairs = relation_probe_pairs(&spec, true);
        assert_eq!(json_pairs.len(), 5);
        match &json_pairs[0].true_payload {
            RelationPayload::JsonFragment(fragment) => {
                assert_eq!(
                    fragment["customer"]["email"]["equals"],
                    "alice@example.test"
                );
            }
            other => panic!("unexpected payload: {other:?}"),
        }
        let query_pairs = relation_probe_pairs(&spec, false);
        assert_eq!(query_pairs.len(), 4);
        match &query_pairs[0].true_payload {
            RelationPayload::ExtraKey(key, value) => {
                assert_eq!(key, "customer__email__exact");
                assert_eq!(value, "alice@example.test");
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[test]
    fn relation_fragment_deep_merge_at_root() {
        let mut body: Value = serde_json::from_str(r#"{"filter":{"status":"paid"}}"#).unwrap();
        let fragment = relation_fragment(
            &["customer".to_string(), "email".to_string()],
            operator_object("equals", "alice@example.test"),
        );
        let root = json_root_mut(&mut body, &["filter".to_string()]);
        deep_merge(root, fragment);
        assert_eq!(body["filter"]["status"], "paid");
        assert_eq!(
            body["filter"]["customer"]["email"]["equals"],
            "alice@example.test"
        );
    }

    #[test]
    fn cross_canary_validation_and_tenant_b_headers() {
        let own = parse_relation_spec("customer.email=alice@example.test").unwrap();
        let cross = parse_relation_spec("customer.email=bob@example.test").unwrap();
        assert!(
            validate_cross_canaries(std::slice::from_ref(&own), std::slice::from_ref(&cross))
                .is_ok()
        );
        assert!(validate_cross_canaries(&[], std::slice::from_ref(&cross)).is_err());
        assert!(
            validate_cross_canaries(std::slice::from_ref(&own), std::slice::from_ref(&own))
                .is_err()
        );

        let cfg = Config {
            url: Url {
                scheme: "http".into(),
                host: "127.0.0.1".into(),
                port: 18080,
                path: "/".into(),
                params: vec![],
            },
            method: "POST".into(),
            body: None,
            headers: vec![
                ("Cookie".into(), "session=tenant-a".into()),
                ("Authorization".into(), "Bearer a".into()),
                ("X-Trace".into(), "1".into()),
            ],
            cookies: vec![],
            insecure: false,
            only_param: None,
            authorized: false,
            orm_probes: false,
            header_probes: false,
            ai_probes: false,
            waf_probe: false,
            variants: false,
            auth_probes: false,
            so_id: false,
            budget: None,
            proxy: None,
            login_url: None,
            login_data: None,
            session_file: None,
            app_model: None,
            tamper: vec![],
            oob_listen: None,
            oob_host: None,
            render_cmd: None,
            orm_relations: vec![own],
            orm_relation_root: vec![],
            cross_canaries: vec![cross],
            tenant_b_headers: vec![("Authorization".into(), "Bearer b".into())],
            tenant_b_cookies: vec!["session=tenant-b".into()],
            second_order: None,
            allow_timing: false,
            deep: false,
            threads: 1,
            delay_ms: 0,
            repeats: 2,
            out: None,
            json_output: false,
            quiet: false,
            verbose: false,
            color: None,
            crawl: false,
            crawl_depth: 2,
            crawl_max_pages: 50,
            canary_graph: false,
            api_discovery: false,
            trigger_headers: vec![],
            trigger_cookies: vec![],
            identities: vec![],
            command: CommandKind::Legacy,
        };
        let headers = tenant_b_identity_headers(&cfg).unwrap();
        assert!(headers
            .iter()
            .any(|(k, v)| k == "Cookie" && v == "session=tenant-b"));
        assert!(headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer b"));
        assert!(headers.iter().any(|(k, _)| k == "X-Trace"));
        assert!(!headers.iter().any(|(_, v)| v.contains("tenant-a")));
    }
}
