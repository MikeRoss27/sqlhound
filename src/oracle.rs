//! Differential oracle: response fingerprinting, clustering, adaptive
//! context inference and robust timing statistics.

use crate::prelude::*;

#[derive(Debug, Clone)]
pub(crate) struct Fingerprint {
    pub(crate) status: u16,
    pub(crate) len: usize,
    pub(crate) tokens: Vec<String>,
    /// Volatile-masked tokens for clustering: numbers, long hex and id-like
    /// tokens collapsed so timestamps/request-ids/counters do not split a
    /// baseline cluster. Raw tokens stay authoritative for oracles (the
    /// order oracle needs real ids).
    pub(crate) cluster_tokens: Vec<String>,
    pub(crate) elapsed_ms: u128,
}
pub(crate) fn cluster_token(token: &str) -> String {
    let has_digit = token.chars().any(|c| c.is_ascii_digit());
    let has_alpha = token.chars().any(|c| c.is_ascii_alphabetic());
    if has_digit && !has_alpha {
        return "#".to_string();
    }
    if token.len() >= 16 && has_digit && has_alpha && token.chars().all(|c| c.is_ascii_hexdigit()) {
        return "#hex".to_string();
    }
    if token.len() >= 20 && has_digit && has_alpha {
        return "#id".to_string();
    }
    token.to_string()
}

/// Mask JWTs (`eyJ<header>.<payload>.<signature>`) in a lowercased body
/// before cluster tokenization. A login baseline that mints a fresh JWT
/// per request (Juice Shop: iat/exp tick every second, RSA signature
/// follows) otherwise splits into short base64url chunks that
/// `cluster_token` cannot mask, and the baseline reads as unstable
/// whenever the samples straddle a second boundary.
pub(crate) fn mask_jwts(lower_body: &str) -> String {
    let bytes = lower_body.as_bytes();
    let mut out = String::with_capacity(lower_body.len());
    let mut i = 0;
    while i < bytes.len() {
        if lower_body[i..].starts_with("eyj") {
            let mut j = i;
            let mut dots = 0;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'-' | b'_' | b'.'))
            {
                if bytes[j] == b'.' {
                    dots += 1;
                }
                j += 1;
            }
            if dots >= 2 && j - i >= 40 {
                out.push_str(" jwt ");
                i = j;
                continue;
            }
        }
        // Push one UTF-8 char verbatim.
        let ch_len = lower_body[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&lower_body[i..i + ch_len]);
        i += ch_len;
    }
    out
}

pub(crate) fn fingerprint(r: &Response) -> Fingerprint {
    let lower = r.body.to_ascii_lowercase();
    let tokens: Vec<String> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect();
    let cluster_tokens = mask_jwts(&lower)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(cluster_token)
        .collect();
    Fingerprint {
        status: r.status,
        len: r.body.len(),
        tokens,
        cluster_tokens,
        elapsed_ms: r.elapsed_ms,
    }
}

pub(crate) fn similarity_tokens(a_status: u16, a: &[String], b_status: u16, b: &[String]) -> f64 {
    if a_status != b_status {
        return 0.0;
    }
    let sa: HashSet<&String> = a.iter().collect();
    let sb: HashSet<&String> = b.iter().collect();
    let union = sa.union(&sb).count();
    let jaccard = if union == 0 {
        1.0
    } else {
        sa.intersection(&sb).count() as f64 / union as f64
    };
    let max_len = a.len().max(b.len());
    let positional = if max_len == 0 {
        1.0
    } else {
        let same = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
        same as f64 / max_len as f64
    };
    0.3 * jaccard + 0.7 * positional * positional
}

/// 0.0..=1.0. Mixes set similarity with order-sensitive similarity so that
/// an ORDER BY oracle (same rows, different order) is visible.
pub(crate) fn similarity(a: &Fingerprint, b: &Fingerprint) -> f64 {
    similarity_tokens(a.status, &a.tokens, b.status, &b.tokens)
}

/// Cluster similarity on volatile-masked tokens: is this the same page
/// shape, ignoring timestamps, counters and request ids?
pub(crate) fn similarity_cluster(a: &Fingerprint, b: &Fingerprint) -> f64 {
    similarity_tokens(a.status, &a.cluster_tokens, b.status, &b.cluster_tokens)
}

/// Similarity to the nearest baseline cluster representative (raw tokens).
/// Rotating/A-B baseline content forms several clusters; a true payload
/// must match one of them, a false payload must diverge from all.
pub(crate) fn nearest_baseline_sim(baselines: &[Fingerprint], fp: &Fingerprint) -> f64 {
    baselines
        .iter()
        .map(|b| similarity(b, fp))
        .fold(0.0_f64, f64::max)
}

pub(crate) fn nearest_baseline_cluster_sim(baselines: &[Fingerprint], fp: &Fingerprint) -> f64 {
    baselines
        .iter()
        .map(|b| similarity_cluster(b, fp))
        .fold(0.0_f64, f64::max)
}

/// Oracle similarity: raw tokens normally (order oracle needs real ids);
/// cluster tokens only when the raw baseline is volatile-unstable.
pub(crate) fn oracle_sim(baselines: &[Fingerprint], fp: &Fingerprint, use_cluster: bool) -> f64 {
    if use_cluster {
        nearest_baseline_cluster_sim(baselines, fp)
    } else {
        nearest_baseline_sim(baselines, fp)
    }
}

/// (raw min sim, cluster min sim) of baselines against the first baseline.
pub(crate) fn baseline_stability(baselines: &[Fingerprint]) -> (f64, f64) {
    if baselines.len() < 2 {
        return (1.0, 1.0);
    }
    let raw = baselines[1..]
        .iter()
        .map(|fp| similarity(&baselines[0], fp))
        .fold(1.0_f64, f64::min);
    // Stability is shift-insensitive (token-set Jaccard on cluster
    // tokens): a rotating CSRF token inserted early in a large HTML
    // page must not declare the baseline unstable.
    let cluster = baselines[1..]
        .iter()
        .map(|fp| {
            if fp.status != baselines[0].status {
                return 0.0;
            }
            let sa: HashSet<&String> = baselines[0].cluster_tokens.iter().collect();
            let sb: HashSet<&String> = fp.cluster_tokens.iter().collect();
            let union = sa.union(&sb).count();
            if union == 0 {
                1.0
            } else {
                sa.intersection(&sb).count() as f64 / union as f64
            }
        })
        .fold(1.0_f64, f64::min);
    (raw, cluster)
}

pub(crate) fn median(mut values: Vec<u128>) -> u128 {
    values.sort_unstable();
    if values.is_empty() {
        0
    } else {
        values[values.len() / 2]
    }
}

pub(crate) struct TimingStats {
    pub(crate) median: u128,
    pub(crate) mad: u128,
    pub(crate) min: u128,
    pub(crate) max: u128,
    pub(crate) n: usize,
}

pub(crate) fn timing_stats(samples: &[u128]) -> TimingStats {
    let med = median(samples.to_vec());
    let deviations: Vec<u128> = samples.iter().map(|s| s.abs_diff(med)).collect();
    TimingStats {
        median: med,
        mad: median(deviations),
        min: samples.iter().min().copied().unwrap_or(0),
        max: samples.iter().max().copied().unwrap_or(0),
        n: samples.len(),
    }
}

/// Robust timing verdict: median delta at least 1s, full separation
/// (slowest control still 500ms below fastest slow sample), and a robust
/// z-score (delta over pooled MAD scale) of at least 4.
pub(crate) fn timing_verdict(slow: &[u128], fast: &[u128]) -> (bool, i128, f64) {
    let s = timing_stats(slow);
    let f = timing_stats(fast);
    let delta = s.median as i128 - f.median as i128;
    let scale = 1.4826 * (s.mad.max(f.mad) as f64) + 50.0;
    let z = delta as f64 / scale;
    let confirmed = delta >= 1000 && s.min > f.max + 500 && z >= 4.0;
    (confirmed, delta, z)
}

pub(crate) fn sql_error(body: &str) -> Option<&'static str> {
    let b = body.to_ascii_lowercase();
    const SIGS: &[&str] = &[
        "sql syntax",
        "syntax error",
        "unknown column",
        "no such column",
        "ora-",
        "unterminated quoted",
        "you have an error in your sql",
        "quoted string not properly terminated",
    ];
    SIGS.iter().find(|s| b.contains(**s)).copied()
}

/// DBMS fingerprint from an error body, when the signature is
/// specific enough to name one.
pub(crate) fn dbms_from_error(body: &str) -> Option<&'static str> {
    let b = body.to_ascii_lowercase();
    for (needle, dbms) in [
        ("postgresql", "PostgreSQL"),
        ("pg_query", "PostgreSQL"),
        ("mysql", "MySQL/MariaDB"),
        ("mariadb", "MySQL/MariaDB"),
        ("sqlite", "SQLite"),
        ("ora-", "Oracle"),
        ("microsoft sql", "MSSQL"),
        ("sql server", "MSSQL"),
        ("odbc", "ODBC"),
    ] {
        if b.contains(needle) {
            return Some(dbms);
        }
    }
    None
}

/// Tamper transforms applied to probe values (never baselines).
pub(crate) fn tamper_value(value: &str, tampers: &[String]) -> String {
    let mut out = value.to_string();
    for tamper in tampers {
        out = match tamper.as_str() {
            "space2comment" => out.replace(' ', "/**/"),
            "randomcase" => out
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if c.is_ascii_alphabetic() && i % 2 == 0 {
                        c.to_ascii_uppercase()
                    } else if c.is_ascii_alphabetic() {
                        c.to_ascii_lowercase()
                    } else {
                        c
                    }
                })
                .collect(),
            "between" => out
                .replace("'1'='1", "'1' BETWEEN '0' AND '2'")
                .replace("'1'='2", "'1' BETWEEN '2' AND '3'")
                .replace("1=1", "2 BETWEEN 1 AND 3")
                .replace("1=2", "2 BETWEEN 3 AND 4"),
            "charencode" => out
                .bytes()
                .map(|b| format!("%{b:02X}"))
                .collect::<Vec<_>>()
                .join(""),
            _ => out,
        };
    }
    out
}

pub(crate) fn is_identifier_param(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "sort",
        "order",
        "group",
        "column",
        "field",
        "metric",
        "dimension",
        "ordering",
    ]
    .iter()
    .any(|k| n.contains(k))
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum SqlContext {
    Str,
    Numeric,
    Identifier,
}

impl SqlContext {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            SqlContext::Str => "string",
            SqlContext::Numeric => "numeric",
            SqlContext::Identifier => "identifier",
        }
    }
}

/// Infer the likely SQL context from the parameter name, its baseline
/// value, and whether a quote probe produced a SQL error. The adaptive
/// oracle probes the inferred context first and skips the others once
/// a reproducible oracle is confirmed.
pub(crate) fn infer_context(
    name: &str,
    value: &str,
    quote_error: bool,
) -> (SqlContext, f64, &'static str) {
    if is_identifier_param(name) {
        return (
            SqlContext::Identifier,
            0.85,
            "identifier-like parameter name",
        );
    }
    if value.trim().parse::<f64>().is_ok() {
        return (SqlContext::Numeric, 0.80, "numeric baseline value");
    }
    if quote_error {
        return (SqlContext::Str, 0.90, "quote probe produced SQL error");
    }
    (SqlContext::Str, 0.60, "default string context")
}

/// Confidence in a confirmed oracle from separation margin and rounds.
pub(crate) fn oracle_confidence(t_min: f64, f_max: f64, rounds: usize) -> f64 {
    let margin = (t_min - f_max).clamp(0.0, 1.0);
    (0.55 + 0.35 * margin + 0.05 * (rounds.saturating_sub(1) as f64)).min(0.99)
}

pub(crate) fn oracle_confirmed(t_min: f64, f_max: f64) -> bool {
    (t_min >= 0.85 && f_max <= 0.70) || (t_min >= 0.95 && f_max < t_min - 0.08)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(status: u16, body: &str) -> Fingerprint {
        fingerprint(&Response {
            status,
            body: body.to_string(),
            elapsed_ms: 1,
        })
    }

    #[test]
    fn similarity_detects_order_change() {
        let a = fp(200, r#"{"results":[{"id":1},{"id":2},{"id":3}]}"#);
        let b = fp(200, r#"{"results":[{"id":3},{"id":2},{"id":1}]}"#);
        assert!(similarity(&a, &a) > 0.99);
        assert!(similarity(&a, &b) < 0.85);
    }

    #[test]
    fn similarity_detects_empty_result() {
        let a = fp(200, r#"{"count":3,"results":["alpha","beta","gamma"]}"#);
        let b = fp(200, r#"{"count":0,"results":[]}"#);
        assert!(similarity(&a, &b) <= 0.70);
    }

    #[test]
    fn cluster_similarity_masks_volatile_tokens() {
        let a = fp(
            200,
            r#"{"count":3,"results":["alpha","beta"],"ts":1765000137,"request_id":"9e3779b97f4a7c15","banner":"alpha"}"#,
        );
        let b = fp(
            200,
            r#"{"count":3,"results":["alpha","beta"],"ts":1765000274,"request_id":"3c6ef372fe94f82b","banner":"beta"}"#,
        );
        assert!(similarity(&a, &b) < 0.85, "raw sim {}", similarity(&a, &b));
        assert!(
            similarity_cluster(&a, &b) >= 0.85,
            "cluster sim {}",
            similarity_cluster(&a, &b)
        );
        // Order oracle still uses raw tokens: ids are not masked there.
        let c = fp(200, r#"{"results":[{"id":1},{"id":2},{"id":3}]}"#);
        let d = fp(200, r#"{"results":[{"id":3},{"id":2},{"id":1}]}"#);
        assert!(similarity(&c, &d) < 0.85);
        assert_eq!(nearest_baseline_sim(&[a.clone(), b.clone()], &b), 1.0);
    }

    #[test]
    fn rotating_jwt_baseline_is_cluster_stable() {
        // Juice Shop login shape: fresh JWT per request, short base64url
        // chunks in payload/signature that per-token masking misses.
        let a = fp(
            200,
            r#"{"authentication":{"token":"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxLCJlbWFpbCI6ImFkbWluQGp1aWNlLXNoLm9wIiwiaWF0IjoxNzY1NTAwMDAwLCJleHAiOjE3NjU1MDM2MDB9.AbC-123_dEf456GhI-789jKl_012MnO-345pQr_678StU-901vWx_234YzA","bid":1,"umail":"admin@juice-sh.op"}}"#,
        );
        let b = fp(
            200,
            r#"{"authentication":{"token":"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxLCJlbWFpbCI6ImFkbWluQGp1aWNlLXNoLm9wIiwiaWF0IjoxNzY1NTAwMDAxLCJleHAiOjE3NjU1MDM2MDF9.XyZ-987_qWe654RtY-321uIo_098PaS-765dFg_432HjK-109lZx_876CvB","bid":1,"umail":"admin@juice-sh.op"}}"#,
        );
        let (raw, cluster) = baseline_stability(&[a.clone(), b.clone()]);
        assert!(raw < 0.85, "raw stability {raw}");
        assert!(cluster >= 0.95, "cluster stability {cluster}");
        // A failed login must still diverge on cluster tokens.
        let denied = fp(401, r#"{"error":"Invalid email or password."}"#);
        assert!(similarity_cluster(&a, &denied) <= 0.70);
    }

    #[test]
    fn timing_stats_and_verdict() {
        let slow = vec![2010, 1995, 2025, 2005];
        let fast = vec![12, 9, 15, 11];
        let stats = timing_stats(&slow);
        assert_eq!(stats.median, 2010);
        assert_eq!(stats.min, 1995);
        let (confirmed, delta, z) = timing_verdict(&slow, &fast);
        assert!(confirmed);
        assert!(delta >= 1000 && z >= 4.0);
        // Overlapping jittery samples must not confirm.
        let jittery_slow = vec![2100, 300, 1900];
        let jittery_fast = vec![250, 1800, 400];
        assert!(!timing_verdict(&jittery_slow, &jittery_fast).0);
        // No delta, no confirm.
        assert!(!timing_verdict(&fast, &fast).0);
    }

    #[test]
    fn adaptive_context_inference_and_confidence() {
        assert_eq!(
            infer_context("sort", "createdAt", false).0,
            SqlContext::Identifier
        );
        assert_eq!(infer_context("id", "42", false).0, SqlContext::Numeric);
        assert_eq!(infer_context("q", "books", true).0, SqlContext::Str);
        assert!(infer_context("q", "books", true).1 > infer_context("q", "books", false).1);
        assert!(oracle_confirmed(1.0, 0.16));
        assert!(oracle_confirmed(0.97, 0.80));
        assert!(!oracle_confirmed(1.0, 0.99));
        assert!(!oracle_confirmed(0.80, 0.10));
        assert!(oracle_confidence(1.0, 0.1, 2) > oracle_confidence(0.9, 0.65, 2));
        assert!(oracle_confidence(1.0, 0.1, 3) >= oracle_confidence(1.0, 0.1, 2));
    }

    #[test]
    fn median_works() {
        assert_eq!(median(vec![10, 30, 20]), 20);
    }
}
