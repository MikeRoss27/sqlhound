//! Findings, terminal UI and machine-readable reports.

use crate::prelude::*;

#[derive(Debug, Default)]
pub(crate) struct Finding {
    pub(crate) param: String,
    pub(crate) score: i32,
    pub(crate) evidence: Vec<String>,
}
pub(crate) fn verdict(score: i32) -> &'static str {
    match score {
        s if s >= 70 => "LIKELY injectable (reproducible oracle)",
        s if s >= 35 => "POSSIBLE (manual confirmation needed)",
        s if s > 0 => "weak signal only",
        _ => "no signal",
    }
}

pub(crate) fn severity(score: i32) -> &'static str {
    match score {
        s if s >= 70 => "LIKELY",
        s if s >= 35 => "POSSIBLE",
        s if s > 0 => "WEAK",
        _ => "CLEAN",
    }
}

pub(crate) fn score_bar(score: i32) -> String {
    let filled = ((score.clamp(0, 100) as usize) * 10 + 50) / 100;
    format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled))
}

pub(crate) struct Ui {
    pub(crate) color: bool,
    pub(crate) quiet: bool,
    pub(crate) verbose: bool,
    pub(crate) json: bool,
}

impl Ui {
    pub(crate) fn from_cfg(cfg: &Config) -> Self {
        use std::io::IsTerminal;
        let color = match cfg.color {
            Some(c) => c && !cfg.json_output,
            None => {
                std::io::stdout().is_terminal()
                    && std::env::var_os("NO_COLOR").is_none()
                    && !cfg.json_output
            }
        };
        Ui {
            color,
            quiet: cfg.quiet,
            verbose: cfg.verbose,
            json: cfg.json_output,
        }
    }

    pub(crate) fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub(crate) fn severity_painted(&self, score: i32) -> String {
        let label = format!("[{}]", severity(score));
        match score {
            s if s >= 70 => self.paint("1;31", &label),
            s if s >= 35 => self.paint("1;33", &label),
            s if s > 0 => self.paint("36", &label),
            _ => self.paint("32", &label),
        }
    }

    pub(crate) fn header(&self, method: &str, target: &str, mode: &str) {
        if self.json || self.quiet {
            return;
        }
        println!(
            "{}",
            self.paint(
                "1",
                "sqlhound 1.7.0 — differential SQLi detection, no extraction"
            )
        );
        println!("  {:<7} {method} {target}", "target");
        println!("  {:<7} {mode}", "mode");
        println!();
    }

    pub(crate) fn progress(&self, index: usize, total: usize, label: &str) {
        use std::io::IsTerminal;
        if self.json || self.quiet || !std::io::stderr().is_terminal() {
            return;
        }
        eprintln!("  {} [{}/{}] {label}", self.paint("36", "▸"), index, total);
    }

    pub(crate) fn render_finding(&self, f: &Finding) {
        if self.json {
            return;
        }
        if self.quiet && f.score < 35 {
            return;
        }
        println!(
            "{} {}  {} {}/100  {}",
            self.severity_painted(f.score),
            self.paint("1", &f.param),
            score_bar(f.score),
            f.score,
            verdict(f.score),
        );
        if self.quiet || (f.score == 0 && !self.verbose) {
            return;
        }
        let n = f.evidence.len();
        for (i, ev) in f.evidence.iter().enumerate() {
            let branch = if i + 1 == n { "└─" } else { "├─" };
            println!("  {branch} {ev}");
        }
    }

    pub(crate) fn summary(&self, findings: &[Finding], requests: usize, elapsed_ms: u128) {
        if self.json {
            return;
        }
        let likely = findings.iter().filter(|f| f.score >= 70).count();
        let possible = findings
            .iter()
            .filter(|f| (35..70).contains(&f.score))
            .count();
        let weak = findings
            .iter()
            .filter(|f| f.score > 0 && f.score < 35)
            .count();
        let clean = findings.iter().filter(|f| f.score == 0).count();
        println!();
        println!(
            "  {:<7} findings={} likely={} possible={} weak={} clean={} requests={} elapsed={:.1}s",
            "summary",
            findings.len(),
            likely,
            possible,
            weak,
            clean,
            requests,
            elapsed_ms as f64 / 1000.0,
        );
        if likely > 0 {
            let names: Vec<&str> = findings
                .iter()
                .filter(|f| f.score >= 70)
                .map(|f| f.param.as_str())
                .collect();
            println!(
                "  {:<7} {} {}",
                "result",
                self.paint("1;31", "LIKELY injectable:"),
                names.join(", ")
            );
        } else if possible > 0 {
            println!(
                "  {:<7} {}",
                "result",
                self.paint("1;33", "POSSIBLE, manual confirmation needed")
            );
        } else {
            println!(
                "  {:<7} {}",
                "result",
                self.paint("32", "no likely injection found")
            );
        }
    }
}

pub(crate) fn build_json_report(
    command: &str,
    target: &str,
    findings: &[Finding],
    requests: usize,
    elapsed_ms: u128,
) -> Value {
    serde_json::json!({
        "tool": "sqlhound",
        "version": "1.7.0",
        "command": command,
        "target": target,
        "requests": requests,
        "elapsed_ms": elapsed_ms,
        "findings": findings.iter().map(|f| serde_json::json!({
            "param": f.param,
            "score": f.score,
            "severity": severity(f.score),
            "verdict": verdict(f.score),
            "evidence": f.evidence,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_score_bar_severity_and_json_report() {
        assert_eq!(score_bar(0), "░░░░░░░░░░");
        assert_eq!(score_bar(100), "██████████");
        assert_eq!(score_bar(50), "█████░░░░░");
        assert_eq!(severity(100), "LIKELY");
        assert_eq!(severity(40), "POSSIBLE");
        assert_eq!(severity(10), "WEAK");
        assert_eq!(severity(0), "CLEAN");
        let ui = Ui {
            color: false,
            quiet: false,
            verbose: false,
            json: false,
        };
        assert_eq!(ui.paint("1;31", "x"), "x");
        let findings = vec![Finding {
            param: "q [query]".into(),
            score: 100,
            evidence: vec!["boolean/string oracle".into()],
        }];
        let report = build_json_report("scan", "GET http://127.0.0.1/search", &findings, 12, 34);
        assert_eq!(report["tool"], "sqlhound");
        assert_eq!(report["findings"][0]["severity"], "LIKELY");
        assert_eq!(report["findings"][0]["score"], 100);
        assert_eq!(report["requests"], 12);
    }
}
