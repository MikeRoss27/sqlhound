//! Adaptive boolean/order oracle probes for classic parameters.

use crate::prelude::*;

impl<'a> Scanner<'a> {
    pub(crate) fn boolean_pair_adaptive(
        &mut self,
        param: &TargetParam,
        baselines: &[Fingerprint],
        label: &str,
        true_value: &str,
        false_value: &str,
        use_cluster: bool,
    ) -> Result<(Option<String>, usize, bool), String> {
        let mut true_sims = Vec::new();
        let mut false_sims = Vec::new();
        let mut rounds = 0usize;
        for _ in 0..self.cfg.repeats {
            let (_, t) = self.fetch_value(param, true_value)?;
            let (_, f) = self.fetch_value(param, false_value)?;
            true_sims.push(oracle_sim(baselines, &t, use_cluster));
            false_sims.push(oracle_sim(baselines, &f, use_cluster));
            rounds += 1;
            if rounds >= 2 {
                let t_min = true_sims.iter().cloned().fold(1.0_f64, f64::min);
                let f_max = false_sims.iter().cloned().fold(0.0_f64, f64::max);
                if oracle_confirmed(t_min, f_max) {
                    break;
                }
                // Rejected: true and false behave the same twice.
                let no_signal = true_sims
                    .iter()
                    .zip(&false_sims)
                    .all(|(t, f)| (t - f).abs() < 0.08);
                if no_signal {
                    break;
                }
            }
        }
        let t_min = true_sims.iter().cloned().fold(1.0_f64, f64::min);
        let f_max = false_sims.iter().cloned().fold(0.0_f64, f64::max);
        if oracle_confirmed(t_min, f_max) {
            let conf = oracle_confidence(t_min, f_max, rounds);
            Ok((Some(format!(
                "{label}: true~baseline (min sim {t_min:.2}), false diverges (max sim {f_max:.2}), {rounds} A/B rounds, confidence {conf:.2}"
            )), rounds, true))
        } else {
            Ok((None, rounds, false))
        }
    }

    pub(crate) fn scan_param(&mut self, param: &TargetParam) -> Result<Finding, String> {
        let name = param.leaf.clone();
        let value = param.value.clone();
        let mut finding = Finding {
            param: param.label(),
            ..Default::default()
        };

        let requests_before = self.requests;
        // Baseline stability first: an unstable endpoint cannot produce an
        // oracle. Adaptive: two samples, a third only when borderline.
        let mut baselines = Vec::new();
        for _ in 0..2 {
            let (_, fp) = self.fetch_baseline()?;
            baselines.push(fp);
        }
        let (_, borderline) = baseline_stability(&baselines);
        if (0.70..0.95).contains(&borderline) {
            let (_, fp) = self.fetch_baseline()?;
            baselines.push(fp);
        }
        let baseline = baselines[0].clone();
        let (raw_stability, stability) = baseline_stability(&baselines);
        let _ = raw_stability;
        if stability < 0.85 {
            finding.evidence.push(format!(
                "baseline unstable (min sim {stability:.2}); oracle results would be unreliable, skipping strong claims"
            ));
            return Ok(finding);
        }
        finding.evidence.push(format!(
            "baseline stable (status {}, {} bytes, cluster sim {stability:.2}, raw sim {raw_stability:.2})",
            baseline.status, baseline.len
        ));
        // Volatile baseline (timestamps/ids/rotating content): compare
        // oracles on cluster tokens. Stable baseline: raw tokens, so the
        // order oracle keeps real ids.
        let use_cluster = raw_stability < 0.85;

        // 1) Syntax-break / error differential (weak signal alone), and
        // context inference for the adaptive oracle.
        let mut quote_error = false;
        for probe in [format!("{value}'"), format!("{value}\"")] {
            let (r, fp) = self.fetch_value(param, &probe)?;
            if let Some(sig) = sql_error(&r.body) {
                quote_error = true;
                finding.score += 25;
                finding.evidence.push(format!(
                    "error differential: probe produced SQL error signature '{sig}' (status {})",
                    r.status
                ));
                break;
            } else if fp.status >= 500 && baseline.status < 500 {
                finding.score += 15;
                finding.evidence.push(format!(
                    "error differential: probe status {} vs baseline {}",
                    fp.status, baseline.status
                ));
                break;
            }
        }
        let (context, context_conf, context_reason) = infer_context(&name, &value, quote_error);

        // 2) Adaptive oracle: probe the inferred context first, stop at
        // the first reproducible confirmation, skip the other contexts.
        let candidates = oracle_candidates(context, &value, quote_error);
        let mut confirmed_label: Option<&str> = None;
        let mut skipped: Vec<&str> = Vec::new();
        for (label, t, f, points) in &candidates {
            if confirmed_label.is_some() {
                skipped.push(label);
                continue;
            }
            if *label == "identifier/order-oracle" {
                let (r, fp) = self.fetch_value(param, "__sqlhound_invalid__")?;
                if fp.status != baseline.status || sql_error(&r.body).is_some() {
                    finding.score += 20;
                    finding.evidence.push(format!(
                        "dynamic identifier: invalid identifier changed response (status {} vs baseline {})",
                        fp.status, baseline.status
                    ));
                }
            }
            let (evidence, _rounds, confirmed) =
                self.boolean_pair_adaptive(param, &baselines, label, t, f, use_cluster)?;
            if confirmed {
                confirmed_label = Some(label);
                finding.score += points;
                if let Some(ev) = evidence {
                    finding.evidence.push(ev);
                }
            }
        }
        finding.evidence.push(format!(
            "adaptive oracle: context={} (confidence {context_conf:.2}, {context_reason}){}{}",
            context.label(),
            match confirmed_label {
                Some(label) => format!(", confirmed via {label}"),
                None => ", no context confirmed".to_string(),
            },
            if skipped.is_empty() {
                String::new()
            } else {
                format!(", skipped {}", skipped.join(", "))
            },
        ));

        // 3) Type confusion, only while the verdict is still open.
        if finding.score < 70 {
            let (_, fp) = self.fetch_duplicate(param)?;
            let sim = oracle_sim(&baselines, &fp, use_cluster);
            if sim <= 0.70 {
                finding.score += 10;
                finding.evidence.push(format!(
                    "type confusion surface: duplicated parameter/key diverges from baseline (sim {sim:.2}); manual review needed"
                ));
            }
        }

        // 5) ORM operator/lookup probes, opt-in only. Each validated pair
        // is worth 35, capped at 70: one dialect alone stays "possible",
        // two independent dialects make a reproducible ORM oracle.
        if self.cfg.orm_probes {
            let mut orm_score = 0;
            for pair in orm_probe_pairs(param) {
                if let Some(ev) = self.boolean_pair_probe(param, &baselines, &pair, use_cluster)? {
                    orm_score += 35;
                    finding.evidence.push(ev);
                }
            }
            if orm_score > 0 {
                finding.score += orm_score.min(70);
                finding.evidence.push(
                    "orm leak: backend interprets operator/lookup filters on this field; check which fields and relations are filterable".to_string(),
                );
            }
        }

        // 6) Bounded timing, opt-in only. Interleaved AB/BA sampling to
        // cancel drift, at least 3 pairs, robust verdict (median delta,
        // full separation, MAD-based z-score).
        if self.cfg.allow_timing {
            let samples = self.cfg.repeats.max(3);
            let mut slow = Vec::new();
            let mut fast = Vec::new();
            for i in 0..samples {
                let slow_payload = format!("{value}' AND SLEEP(2)-- -");
                let fast_payload = format!("{value}' AND SLEEP(0)-- -");
                if i % 2 == 0 {
                    let (_, fp) = self.fetch_value(param, &slow_payload)?;
                    slow.push(fp.elapsed_ms);
                    let (_, fp) = self.fetch_value(param, &fast_payload)?;
                    fast.push(fp.elapsed_ms);
                } else {
                    let (_, fp) = self.fetch_value(param, &fast_payload)?;
                    fast.push(fp.elapsed_ms);
                    let (_, fp) = self.fetch_value(param, &slow_payload)?;
                    slow.push(fp.elapsed_ms);
                }
            }
            let s = timing_stats(&slow);
            let f = timing_stats(&fast);
            let (confirmed, delta, z) = timing_verdict(&slow, &fast);
            let stats = format!(
                "slow median {}ms (MAD {}, range {}-{}ms, n={}), control median {}ms (MAD {}, range {}-{}ms, n={}), delta {delta}ms, robust z {z:.1}",
                s.median, s.mad, s.min, s.max, s.n,
                f.median, f.mad, f.min, f.max, f.n,
            );
            if confirmed {
                finding.score += 50;
                finding.evidence.push(format!("timing oracle: {stats}"));
            } else if delta >= 1000 {
                finding.score += 15;
                finding.evidence.push(format!(
                    "timing signal inconclusive (delta without separation/robust z): {stats}"
                ));
            }
        }

        finding.score = finding.score.min(100);
        finding.evidence.push(format!(
            "requests used for this parameter: {}",
            self.requests - requests_before
        ));
        Ok(finding)
    }
}

/// Ordered boolean/order oracle candidates for a context. The inferred
/// context goes first; the scanner stops at the first confirmation.
///
/// When the quote probe produced a SQL error but the plain string pair
/// cannot confirm, closing-context pairs follow: the value may sit
/// inside `LIKE '%...%'`, parentheses, or trailing syntax that a plain
/// `' AND '1'='1` never closes (Juice Shop search is the canonical
/// case: `((name LIKE '%q%' OR ...) AND ...)` needs `%')) AND 1=1-- `).
/// Gated on the error differential so safe surfaces pay no extra
/// requests.
pub(crate) fn oracle_candidates(
    context: SqlContext,
    value: &str,
    quote_error: bool,
) -> Vec<(&'static str, String, String, i32)> {
    let string_pair = (
        "boolean/string",
        format!("{value}' AND '1'='1"),
        format!("{value}' AND '1'='2"),
        70,
    );
    let numeric_pair = (
        "boolean/numeric",
        format!("{value} AND 1=1"),
        format!("{value} AND 1=2"),
        70,
    );
    let order_pair = (
        "identifier/order-oracle",
        format!("(CASE WHEN 1=1 THEN {value} ELSE id END)"),
        format!("(CASE WHEN 1=2 THEN {value} ELSE id END)"),
        70,
    );
    let closing_pairs = [
        (
            "boolean/like-paren",
            format!("{value}%')) AND 1=1-- "),
            format!("{value}%')) AND 1=2-- "),
            70,
        ),
        (
            "boolean/like",
            format!("{value}%' AND 1=1-- "),
            format!("{value}%' AND 1=2-- "),
            70,
        ),
        (
            "boolean/paren",
            format!("{value}') AND 1=1-- "),
            format!("{value}') AND 1=2-- "),
            70,
        ),
        (
            "boolean/comment",
            format!("{value}' AND 1=1-- "),
            format!("{value}' AND 1=2-- "),
            70,
        ),
    ];
    match context {
        SqlContext::Str => {
            let mut v = vec![string_pair, numeric_pair];
            if quote_error {
                v.extend(closing_pairs);
            }
            v
        }
        SqlContext::Numeric => vec![numeric_pair, string_pair],
        SqlContext::Identifier => vec![order_pair, string_pair, numeric_pair],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_pairs_only_after_quote_error() {
        let plain: Vec<_> = oracle_candidates(SqlContext::Str, "apple", false)
            .iter()
            .map(|c| c.0)
            .collect();
        assert_eq!(plain, ["boolean/string", "boolean/numeric"]);

        let closing = oracle_candidates(SqlContext::Str, "apple", true);
        let labels: Vec<_> = closing.iter().map(|c| c.0).collect();
        assert_eq!(
            labels,
            [
                "boolean/string",
                "boolean/numeric",
                "boolean/like-paren",
                "boolean/like",
                "boolean/paren",
                "boolean/comment",
            ]
        );
        // Juice Shop search shape: LIKE '%q%' inside double parentheses.
        assert_eq!(closing[2].1, "apple%')) AND 1=1-- ");
        assert_eq!(closing[2].2, "apple%')) AND 1=2-- ");
    }
}
