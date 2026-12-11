//! Findings, terminal UI and machine-readable reports.

use crate::prelude::*;

#[derive(Debug, Default)]
pub(crate) struct Finding {
    pub(crate) param: String,
    pub(crate) score: i32,
    pub(crate) evidence: Vec<String>,
    /// Replayable proof: curl commands baseline/true/false.
    pub(crate) proof: Vec<String>,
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
        if self.color {
            println!("{}", rotating_banner());
        } else {
            println!("{}", BANNER);
        }
        println!("  {:<7} {method} {target}", "target");
        println!("  {:<7} {mode}", "mode");
        println!();
    }

    pub(crate) fn progress(&self, index: usize, total: usize, label: &str) {
        use std::io::IsTerminal;
        if self.json || self.quiet || !std::io::stderr().is_terminal() {
            return;
        }
        let pct = (index * 100).checked_div(total).unwrap_or(100);
        let filled = pct * 20 / 100;
        let bar = format!("{}{}", "█".repeat(filled), "░".repeat(20 - filled));
        let label: String = label.chars().take(48).collect();
        eprint!(
            "\r  {} [{bar}] {index}/{total} {pct}% {label}\x1b[K",
            self.paint("36", "▸")
        );
        if index >= total {
            eprintln!();
        }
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
        for chain in attack_chains(findings) {
            println!("  {:<7} {}", "chain", chain);
        }
    }
}

/// ANSI gradient colorization of the scene banner: cyan to green
/// across columns, BBS style. Plain BANNER remains the fallback.
pub(crate) fn scene_banner() -> String {
    const PALETTE: [u16; 8] = [51, 45, 39, 33, 42, 46, 82, 118];
    let mut out = String::new();
    for line in BANNER_SCENE.lines() {
        let width = line.chars().count().max(1);
        for (i, c) in line.chars().enumerate() {
            if c == ' ' {
                out.push(' ');
            } else {
                let color = PALETTE[(i * PALETTE.len()) / width];
                out.push_str(&format!("\x1b[38;5;{color}m{c}"));
            }
        }
        out.push_str("\x1b[0m\n");
    }
    out.trim_end().to_string()
}

/// Rotates the color banner per run: BBS scene gradient, halftone
/// dots in white, or plain ansi_shadow in bold cyan.
pub(crate) fn rotating_banner() -> String {
    match next_banner_index() % 3 {
        0 => scene_banner(),
        1 => format!("\x1b[1;37m{BANNER_DOTS}\x1b[0m"),
        _ => format!("\x1b[1;36m{BANNER}\x1b[0m"),
    }
}

/// Persistent rotation counter in the user cache dir so consecutive
/// runs cycle scene -> dots -> ansi_shadow. Falls back to epoch
/// seconds when the cache dir is unavailable.
fn next_banner_index() -> u64 {
    let fallback = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let Some(home) = std::env::var_os("HOME") else {
        return fallback;
    };
    let dir = std::path::PathBuf::from(home).join(".cache/sqlhound");
    if std::fs::create_dir_all(&dir).is_err() {
        return fallback;
    }
    let file = dir.join("banner-counter");
    let current: u64 = std::fs::read_to_string(&file)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let _ = std::fs::write(&file, (current + 1).to_string());
    current
}

/// Attack-chain graph: link confirmed findings into paths an
/// attacker would actually walk (identity view -> injectable
/// surface -> stored trigger / cross-tenant), instead of isolated
/// findings. Only score>=70 nodes form chains.
pub(crate) fn attack_chains(findings: &[Finding]) -> Vec<String> {
    let strong: Vec<&Finding> = findings.iter().filter(|f| f.score >= 70).collect();
    let has = |needle: &str| {
        strong
            .iter()
            .find(|f| f.param.to_ascii_lowercase().contains(needle))
            .map(|f| f.param.clone())
    };
    let identity = has("identities");
    let second = has("second-order").or_else(|| has("canary"));
    let cross = has("cross-tenant");
    let sqli: Vec<String> = strong
        .iter()
        .filter(|f| {
            let p = f.param.to_ascii_lowercase();
            !p.contains("identities") && !p.contains("second-order") && !p.contains("cross")
        })
        .map(|f| f.param.clone())
        .collect();
    let mut chains = Vec::new();
    if let (Some(id), Some(first)) = (&identity, sqli.first()) {
        chains.push(format!(
            "identity differential ({id}) -> injectable surface ({first})"
        ));
    }
    if let (Some(sec), Some(first)) = (&second, sqli.first()) {
        chains.push(format!(
            "stored payload ({sec}) -> trigger surface ({first})"
        ));
    }
    if let (Some(cr), Some(first)) = (&cross, sqli.first()) {
        chains.push(format!(
            "cross-tenant filter ({cr}) -> injectable surface ({first})"
        ));
    }
    if sqli.len() > 1 {
        chains.push(format!(
            "multiple injectable surfaces: {}",
            sqli.join(" + ")
        ));
    }
    chains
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
        "version": env!("CARGO_PKG_VERSION"),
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
            "proof": f.proof,
        })).collect::<Vec<_>>(),
        "attack_chains": attack_chains(findings),
    })
}

pub(crate) fn build_markdown_report(
    method: &str,
    target: &str,
    findings: &[Finding],
    requests: usize,
) -> String {
    let mut report = String::new();
    report.push_str("# sqlhound report\n\n");
    report.push_str(&format!(
        "Target: `{method} {target}`  \nRequests: {requests}\n\n"
    ));
    let chains = attack_chains(findings);
    if !chains.is_empty() {
        report.push_str("## Attack chains\n\n");
        for chain in &chains {
            report.push_str(&format!("- {chain}\n"));
        }
        report.push('\n');
    }
    for f in findings {
        report.push_str(&format!(
            "## Parameter `{}` — score {} ({})\n\n",
            f.param,
            f.score,
            verdict(f.score)
        ));
        for ev in &f.evidence {
            report.push_str(&format!("- {ev}\n"));
        }
        if !f.proof.is_empty() {
            report.push_str(
                "\nReplayable proof (sensitive header values redacted; \
                 substitute your own session before replaying):\n\n```bash\n",
            );
            for line in &f.proof {
                report.push_str(line);
                report.push('\n');
            }
            report.push_str("```\n");
        }
        report.push('\n');
    }
    report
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
            proof: vec!["# true\ncurl -s 'http://127.0.0.1/search?q=x'".into()],
        }];
        let report = build_json_report("scan", "GET http://127.0.0.1/search", &findings, 12, 34);
        assert_eq!(report["tool"], "sqlhound");
        assert_eq!(report["findings"][0]["severity"], "LIKELY");
        assert_eq!(report["findings"][0]["score"], 100);
        assert_eq!(report["requests"], 12);
        let md = build_markdown_report("GET", "http://127.0.0.1/search", &findings, 12);
        assert!(md.contains("Replayable proof"));
        assert!(md.contains("curl -s 'http://127.0.0.1/search?q=x'"));
    }
}
