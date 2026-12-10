#!/usr/bin/env python3
"""Ground-truth benchmark for sqlhound against its own lab.

This is deliberately NOT a claim of superiority over sqlmap/Ghauri: the lab
was built alongside the scanner, so a perfect score here only proves the
scanner still detects every surface it was designed for, with no LIKELY
false positives on the paired safe surfaces, and measures the request cost
of doing so. External targets (DVWA/WebGoat/Juice Shop, per-stack apps)
remain the honest next step; this harness is the regression floor and the
shape those runs should report in.

Each scenario runs against a fresh lab process (stored records and error
variants poison later runs) and is judged on the best finding score:
positive scenarios must reach LIKELY (>= 70), negative ones must not.
Aggregate scenarios (discover/canary) are judged on finding counts.
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIKELY = 70


@dataclass
class Scenario:
    name: str
    args: list[str]  # {base} is replaced with the lab origin
    expect: str  # "positive" | "negative" | "aggregate"
    expect_likely: int = 0
    expect_clean: int = 0
    files: dict[str, str] = field(default_factory=dict)  # name -> template
    judge_param: str = ""  # only findings whose param contains this count


def scenarios() -> list[Scenario]:
    return [
        Scenario("get-search", ["scan", "{base}/search?q=books"], "positive"),
        Scenario("get-safe", ["scan", "{base}/safe?q=books"], "negative"),
        Scenario("like-search", ["scan", "{base}/like-search?q=apple"], "positive"),
        Scenario("like-safe", ["scan", "{base}/like-safe?q=apple"], "negative"),
        Scenario("deep-or", ["scan", "{base}/or-search?q=nonexistent", "--deep"], "positive"),
        Scenario("deep-dq", ["scan", "{base}/dq-search?q=apple", "--deep"], "positive"),
        Scenario("deep-waf", ["scan", "{base}/waf-search?q=apple", "--deep"], "positive"),
        Scenario("deep-safe", ["scan", "{base}/like-safe?q=apple", "--deep"], "negative"),
        Scenario("timing-mysql", ["scan", "{base}/search?q=books", "--allow-timing"], "positive"),
        Scenario("timing-pg", ["scan", "{base}/timing-pg?q=apple", "--allow-timing"], "positive"),
        Scenario("timing-mssql", ["scan", "{base}/timing-mssql?q=apple", "--allow-timing"], "positive"),
        Scenario("timing-sqlite", ["scan", "{base}/timing-sqlite?q=apple", "--allow-timing"], "positive"),
        Scenario("get-invoices-sort", ["scan", "{base}/invoices?sort=createdAt"], "positive"),
        Scenario("json-search", ["scan", "{base}/api/search", "--data-json", '{"q":"books"}'], "positive"),
        Scenario("json-safe", ["scan", "{base}/api/safe", "--data-json", '{"q":"books"}'], "negative"),
        Scenario(
            "json-nested",
            ["scan", "{base}/api/nested-search", "--data-json", '{"filter":{"q":"books"},"limit":20}', "--param", "filter.q"],
            "positive",
        ),
        Scenario("form-search", ["scan", "{base}/api/search", "--data-form", "q=books"], "positive"),
        Scenario("dynamic-volatile", ["scan", "{base}/api/dynamic-search?q=books"], "positive"),
        Scenario(
            "graphql-variables",
            ["scan", "{base}/graphql", "--gql-query", "query($q:String){search(q:$q){id}}",
             "--graphql-variables", '{"q":"books"}'],
            "positive",
        ),
        Scenario(
            "graphql-inline",
            ["scan", "{base}/graphql", "--gql-query", '{search(q:"books"){id}}'],
            "positive",
        ),
        Scenario(
            "graphql-safe",
            ["scan", "{base}/graphql", "--gql-query", '{safe(q:"books"){id}}'],
            "negative",
        ),
        Scenario(
            "orm-probes",
            ["scan", "{base}/api/orm-search", "--data-json", '{"q":"books"}', "--orm-probes"],
            "positive",
        ),
        Scenario(
            "orm-safe",
            ["scan", "{base}/api/orm-safe", "--data-json", '{"q":"books"}', "--orm-probes"],
            "negative",
        ),
        Scenario(
            "orm-relation",
            ["scan", "{base}/api/orders", "--data-json", '{"status":"paid"}',
             "--orm-relation", "customer.email=alice@example.test"],
            "positive",
        ),
        Scenario(
            "orm-relation-safe",
            ["scan", "{base}/api/orders-safe", "--data-json", '{"status":"paid"}',
             "--orm-relation", "customer.email=alice@example.test"],
            "negative",
        ),
        Scenario(
            "private-search-cookie",
            ["scan", "{base}/api/private-search", "--data-json", '{"q":"books"}',
             "-b", "session=lab-session"],
            "positive",
        ),
        Scenario(
            "cross-tenant",
            ["scan", "{base}/api/tenant-orders", "--data-json", '{"status":"paid"}',
             "-b", "session=tenant-a", "--tenant-b-cookie", "session=tenant-b",
             "--orm-relation", "customer.email=alice@example.test",
             "--orm-cross-canary", "customer.email=bob@example.test"],
            "positive", judge_param="[cross-tenant]",
        ),
        Scenario(
            "cross-tenant-safe",
            ["scan", "{base}/api/tenant-orders-safe", "--data-json", '{"status":"paid"}',
             "-b", "session=tenant-a", "--tenant-b-cookie", "session=tenant-b",
             "--orm-relation", "customer.email=alice@example.test",
             "--orm-cross-canary", "customer.email=bob@example.test"],
            "negative", judge_param="[cross-tenant]",
        ),
        Scenario(
            "second-order",
            ["second-order", "--store", "{store}", "--trigger", "{trigger}"],
            "positive",
            files={
                "store": "POST /api/profile HTTP/1.1\nHost: {host}\n"
                         "Content-Type: application/json\n\n"
                         '{"name":"{{payload}}"}',
                "trigger": "GET /admin/report?owner={{canary}} HTTP/1.1\n"
                           "Host: {host}\n\n",
            },
        ),
        Scenario(
            "second-order-safe",
            ["second-order", "--store", "{store}", "--trigger", "{trigger}"],
            "negative",
            files={
                "store": "POST /api/profile HTTP/1.1\nHost: {host}\n"
                         "Content-Type: application/json\n\n"
                         '{"name":"{{payload}}"}',
                "trigger": "GET /admin/report-safe?owner={{canary}} HTTP/1.1\n"
                           "Host: {host}\n\n",
            },
        ),
        Scenario("header-xff", ["scan", "{base}/header-search", "--header-probes",
                                "-H", "X-Forwarded-For: apple", "--param", "X-Forwarded-For"], "positive"),
        Scenario("cookie-pref", ["scan", "{base}/cookie-search", "--header-probes",
                                 "-b", "pref=apple", "--param", "pref"], "positive"),
        Scenario("multipart-search", ["scan", "{base}/multipart-search",
                                      "--data-multipart", "q=books"], "positive"),
        Scenario("xml-search", ["scan", "{base}/xml-search",
                                "--data-xml", "<search><q>books</q></search>"], "positive"),
        Scenario("login-auth-search", ["scan", "{base}/auth-search?q=books",
                                       "--login-url", "{base}/login",
                                       "--login-data", "user=alice&pass=wonderland"],
                 "positive"),
        Scenario("oob-callback", ["scan", "{base}/oob-search?q=apple",
                                  "--oob-listen", "18097"], "positive"),
        Scenario("paren-rebalanced", ["scan", "{base}/paren-search?q=apple"], "positive"),
        Scenario("sort-backtick", ["scan", "{base}/sort-backtick?sort=name"], "positive"),
        Scenario("limit-case", ["scan", "{base}/limit-search?limit=3"], "positive"),
        Scenario("error-canary-pg", ["scan", "{base}/error-pg?q=apple", "--deep"], "positive"),
        Scenario("union-canary", ["scan", "{base}/union-search?q=apple", "--deep"], "positive"),
        Scenario("postgrest-or", ["scan", "{base}/postgrest?or=status.eq.draft",
                                  "--orm-probes"], "positive"),
        Scenario("sort-alias", ["scan", "{base}/sort-alias?sort=name"], "positive"),
        Scenario("junk-control-safe", ["scan", "{base}/junk-search?q=apple"], "negative"),
        Scenario("crawl", ["crawl", "{base}/"], "aggregate",
                 expect_likely=5, expect_clean=3),
        Scenario("discover", ["discover", "{base}/"], "aggregate",
                 expect_likely=14, expect_clean=5),
        Scenario(
            "canary-multi-identity",
            ["canary", "{base}/", "-b", "session=user-session",
             "--trigger-cookie", "session=admin-session"],
            "aggregate", expect_likely=2, expect_clean=1,
        ),
    ]


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Lab:
    def __enter__(self) -> "Lab":
        self.port = free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.proc = subprocess.Popen(
            [sys.executable, str(ROOT / "lab" / "lab.py"), "--port", str(self.port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                urllib.request.urlopen(self.base + "/", timeout=1)
                return self
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("lab did not start")

    def __exit__(self, *exc) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def run_scenario(binary: Path, scenario: Scenario) -> dict:
    with Lab() as lab, tempfile.TemporaryDirectory() as tmp:
        host = f"127.0.0.1:{lab.port}"
        paths = {}
        for name, template in scenario.files.items():
            path = Path(tmp) / f"{name}.http"
            path.write_text(template.replace("{host}", host))
            paths[name] = str(path)
        args = [
            a.replace("{base}", lab.base)
             .replace("{store}", paths.get("store", ""))
             .replace("{trigger}", paths.get("trigger", ""))
            for a in scenario.args
        ]
        started = time.time()
        proc = subprocess.run(
            [str(binary), "--json", *args, "--delay-ms", "1"],
            capture_output=True, text=True, timeout=300,
        )
        elapsed = time.time() - started
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"name": scenario.name, "expect": scenario.expect, "ok": False,
                "error": f"exit {proc.returncode}, stdout not JSON: {proc.stdout[:200]!r} "
                         f"stderr: {proc.stderr[:200]!r}"}
    findings = report["findings"]
    judged = [f for f in findings if scenario.judge_param in f["param"]] \
        if scenario.judge_param else findings
    scores = [f["score"] for f in judged]
    likely = sum(1 for s in scores if s >= LIKELY)
    clean = sum(1 for s in scores if s < LIKELY)
    best = max(scores, default=0)
    if scenario.expect == "positive":
        ok = best >= LIKELY
    elif scenario.expect == "negative":
        ok = best < LIKELY
    else:
        ok = likely == scenario.expect_likely and clean == scenario.expect_clean
    return {
        "name": scenario.name, "expect": scenario.expect, "ok": ok,
        "best_score": best, "likely": likely, "clean": clean,
        "findings": len(findings), "requests": report["requests"],
        "elapsed_s": round(elapsed, 2), "exit": proc.returncode,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=str(ROOT / "target" / "debug" / "sqlhound"))
    parser.add_argument("--out", help="write JSON results to this path")
    parser.add_argument("--markdown", help="write a Markdown report to this path")
    opts = parser.parse_args()

    binary = Path(opts.binary)
    if not binary.exists():
        print(f"binary not found: {binary} (run cargo build first)", file=sys.stderr)
        return 2

    results = []
    for scenario in scenarios():
        result = run_scenario(binary, scenario)
        results.append(result)
        mark = "PASS" if result["ok"] else "FAIL"
        detail = result.get("error") or (
            f"best={result['best_score']} likely={result['likely']} "
            f"clean={result['clean']} requests={result['requests']} "
            f"{result['elapsed_s']}s"
        )
        print(f"[{mark}] {scenario.name:<24} {scenario.expect:<9} {detail}")

    positives = [r for r in results if r["expect"] == "positive"]
    negatives = [r for r in results if r["expect"] == "negative"]
    tp = sum(1 for r in positives if r["ok"])
    fp = sum(1 for r in negatives if not r["ok"])
    total_requests = sum(r.get("requests", 0) for r in results)
    summary = {
        "scenarios": len(results),
        "passed": sum(1 for r in results if r["ok"]),
        "recall_positive_scenarios": f"{tp}/{len(positives)}",
        "false_positives_negative_scenarios": f"{fp}/{len(negatives)}",
        "total_requests": total_requests,
        "mean_requests_per_scenario": round(total_requests / len(results), 1),
    }
    print(json.dumps(summary, indent=2))

    if opts.out:
        Path(opts.out).write_text(json.dumps(
            {"summary": summary, "results": results}, indent=2) + "\n")
    if opts.markdown:
        lines = [
            "# sqlhound benchmark — lab ground truth",
            "",
            "Internal regression benchmark against `lab/lab.py`, fresh lab per",
            "scenario. This proves the scanner still detects every surface it",
            "was designed for, with no LIKELY false positives on paired safe",
            "surfaces, and measures request cost. The external comparison",
            "against sqlmap/Ghauri lives in `docs/external-benchmark.md`.",
            "",
            "Cross-tenant scenarios are judged on the `[cross-tenant]` finding",
            "only: the relation filter being interpreted is a separate true",
            "positive even when tenant scope holds (score 30 there).",
            "",
            f"- Scenarios passed: **{summary['passed']}/{summary['scenarios']}**",
            f"- Recall (positive scenarios): **{summary['recall_positive_scenarios']}**",
            f"- False positives (negative scenarios): "
            f"**{summary['false_positives_negative_scenarios']}**",
            f"- Total requests: **{summary['total_requests']}** "
            f"(mean {summary['mean_requests_per_scenario']}/scenario, delay 1 ms)",
            "",
            "| Scenario | Expect | Best | Likely | Clean | Requests | Time | Verdict |",
            "|---|---|---:|---:|---:|---:|---:|---|",
        ]
        for r in results:
            if "error" in r:
                lines.append(f"| {r['name']} | {r['expect']} | - | - | - | - | - | FAIL: {r['error']} |")
            else:
                lines.append(
                    f"| {r['name']} | {r['expect']} | {r['best_score']} | {r['likely']} "
                    f"| {r['clean']} | {r['requests']} | {r['elapsed_s']}s "
                    f"| {'PASS' if r['ok'] else 'FAIL'} |")
        lines += ["", "Reproduce: `cargo build && python3 bench/benchmark.py "
                  "--markdown docs/benchmark.md`", ""]
        Path(opts.markdown).write_text("\n".join(lines))
    return 0 if summary["passed"] == summary["scenarios"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
