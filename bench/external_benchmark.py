#!/usr/bin/env python3
"""External SQLi detection benchmark: sqlhound vs sqlmap vs Ghauri.

Targets are local, intentionally vulnerable apps (DVWA, WebGoat, Juice Shop).
A counting reverse proxy sits in front of each target so request counts are
measured the same way for every tool. Detection only: no dumping/extraction.
"""
import http.client
import http.server
import json
import re
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
EXT = ROOT / "bench" / "external"
RESULTS = EXT / "results"
TIMEOUT = 300


def dvwa_cookie(security="low"):
    raw = (EXT / "apps/dvwa/cookies.txt").read_text().strip()
    return re.sub(r"security=[^;]+", f"security={security}", raw)


def webgoat_cookie():
    jar = (EXT / "apps/webgoat/cookies.txt").read_text()
    m = re.search(r"JSESSIONID\s+(\S+)", jar)
    return f"JSESSIONID={m.group(1)}" if m else ""


TARGETS = [
    {
        "name": "dvwa-sqli-low",
        "app": "DVWA (commit 502ac15, security=low, MariaDB 10.11)",
        "url": "http://127.0.0.1:8081/vulnerabilities/sqli/?id=1&Submit=Submit",
        "param": "id",
        "data": None,
        "cookie": dvwa_cookie("low"),
        "vulnerable": True,
    },
    {
        "name": "dvwa-sqli-impossible",
        "app": "DVWA (security=impossible, prepared statements)",
        "url": "http://127.0.0.1:8081/vulnerabilities/sqli/?id=1&Submit=Submit",
        "param": "id",
        "data": None,
        "cookie": dvwa_cookie("impossible"),
        "vulnerable": False,
    },
    {
        "name": "webgoat-assignment5b",
        "app": "WebGoat v2026.4 (SqlInjection assignment5b, HSQLDB)",
        "url": "http://127.0.0.1:8080/WebGoat/SqlInjection/assignment5b",
        "param": "userid",
        "data": "login_count=0&userid=101",
        "cookie": webgoat_cookie(),
        "vulnerable": True,
    },
    {
        "name": "dvwa-sqli-blind-low",
        "app": "DVWA (sqli_blind, security=low)",
        "url": "http://127.0.0.1:8081/vulnerabilities/sqli_blind/?id=1&Submit=Submit",
        "param": "id",
        "data": None,
        "cookie": dvwa_cookie("low"),
        "vulnerable": True,
    },
    {
        "name": "dvwa-sqli-medium",
        "app": "DVWA (security=medium, escaped numeric)",
        "url": "http://127.0.0.1:8081/vulnerabilities/sqli/",
        "param": "id",
        "data": "id=1&Submit=Submit",
        "cookie": dvwa_cookie("medium"),
        "vulnerable": True,
    },
    {
        "name": "juice-shop-login",
        "app": "Juice Shop v20.5.0 (/rest/user/login email, SQLite)",
        "url": "http://127.0.0.1:3000/rest/user/login",
        "param": "email",
        "data": None,
        "json_data": '{"email":"admin@juice-sh.op","password":"admin123"}',
        "cookie": "",
        "vulnerable": True,
    },
    {
        "name": "juice-shop-search",
        "app": "Juice Shop v20.5.0 (/rest/products/search, SQLite)",
        "url": "http://127.0.0.1:3000/rest/products/search?q=apple",
        "param": "q",
        "data": None,
        "cookie": "",
        "vulnerable": True,
    },
    {
        "name": "juice-shop-track-order",
        "app": "Juice Shop v20.5.0 (/rest/track-order/:id, NoSQL-ish hard case)",
        "url": "http://127.0.0.1:3000/rest/track-order/5267-1234",
        "param": "track-order_id",
        "data": None,
        "cookie": "",
        "vulnerable": False,
    },
    {
        "name": "juice-shop-product-id",
        "app": "Juice Shop v20.5.0 (/api/Products/:id, negative control)",
        "url": "http://127.0.0.1:3000/api/Products/1",
        "param": "Product_id",
        "data": None,
        "cookie": "",
        "vulnerable": False,
    },
    {
        "name": "juice-shop-reviews-id",
        "app": "Juice Shop v20.5.0 (/rest/products/:id/reviews, negative control)",
        "url": "http://127.0.0.1:3000/rest/products/1/reviews",
        "param": "product_id",
        "data": None,
        "cookie": "",
        "vulnerable": False,
    },
]


class CountingProxy(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, upstream):
        self.upstream = urlsplit(upstream)
        self.count = 0
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), self._handler())

    def _handler(self):
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _forward(self):
                with proxy.lock:
                    proxy.count += 1
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else None
                headers = {
                    k: v
                    for k, v in self.headers.items()
                    if k.lower()
                    not in ("host", "connection", "content-length", "accept-encoding")
                }
                headers["Host"] = proxy.upstream.netloc
                conn = http.client.HTTPConnection(
                    proxy.upstream.hostname, proxy.upstream.port, timeout=30
                )
                try:
                    conn.request(self.command, self.path, body=body, headers=headers)
                    resp = conn.getresponse()
                    data = resp.read()
                    self.send_response(resp.status, resp.reason)
                    for k, v in resp.getheaders():
                        if k.lower() in (
                            "connection",
                            "content-length",
                            "transfer-encoding",
                            "content-encoding",
                        ):
                            continue
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(data)
                except Exception as exc:  # upstream error -> 502, still counted
                    msg = f"proxy error: {exc}".encode()
                    self.send_response(502)
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                finally:
                    conn.close()

            do_GET = _forward
            do_POST = _forward
            do_PUT = _forward
            do_DELETE = _forward
            do_HEAD = _forward

        return Handler


def commands(target, proxied_url):
    cookie = target["cookie"]
    data = target["data"]
    param = target["param"]

    sqlhound = [
        str(ROOT / "target/debug/sqlhound"),
        "scan",
        proxied_url,
        "--param",
        param,
        "--delay-ms",
        "1",
        "--allow-timing",
        "--json",
    ]
    if data:
        sqlhound += ["--data-form", data]
    if target.get("json_data"):
        sqlhound += ["--data-json", target["json_data"]]
    if cookie:
        sqlhound += ["--cookie", cookie]

    sqlmap = [
        "python3",
        str(EXT / "tools/sqlmap/sqlmap.py"),
        "-u",
        proxied_url,
        "-p",
        param,
        "--batch",
        "--level=1",
        "--risk=1",
        "--technique=BEUST",
        "--flush-session",
        "--timeout=10",
        "--retries=1",
        "--threads=1",
        "--disable-coloring",
        f"--output-dir={RESULTS / ('sqlmap-' + target['name'])}",
    ]
    if data:
        sqlmap.append(f"--data={data}")
    if target.get("json_data"):
        sqlmap += [f"--data={target['json_data']}", "--headers=Content-Type: application/json"]
    if cookie:
        sqlmap.append(f"--cookie={cookie}")

    ghauri = [
        str(EXT / "tools/ghauri-venv/bin/ghauri"),
        "-u",
        proxied_url,
        "-p",
        param,
        "--batch",
        "--flush-session",
        "--level=1",
        "--threads=1",
        "--timeout=10",
        "--retries=1",
    ]
    if data:
        ghauri += ["--data", data]
    if target.get("json_data"):
        ghauri += ["--data", target["json_data"]]
    if cookie:
        ghauri += ["--cookie", cookie]

    return {"sqlhound": sqlhound, "sqlmap": sqlmap, "ghauri": ghauri}


def detected(tool, output):
    if tool == "sqlhound":
        try:
            report = json.loads(output)
            findings = report.get("findings", [])
            best = max((f.get("score", 0) for f in findings), default=0)
            return best >= 70, f"score={best}"
        except Exception:
            return False, "unparseable JSON"
    low = output.lower()
    hit = (
        "is vulnerable" in low
        or "appears to be" in low
        and "injectable" in low
        or "parameter:" in low
        and "type:" in low
    )
    techniques = sorted(set(re.findall(r"type:\s*([a-z\- ]+)", low)))
    return hit, ", ".join(techniques[:4])


def run_one(target, tool):
    proxy = CountingProxy(target["url"])
    port = proxy.server_address[1]
    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    parts = urlsplit(target["url"])
    proxied = f"http://127.0.0.1:{port}{parts.path}"
    if parts.query:
        proxied += f"?{parts.query}"
    cmd = commands(target, proxied)[tool]
    start = time.time()
    timed_out = False
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=TIMEOUT, cwd=ROOT
        )
        output = proc.stdout + "\n" + proc.stderr
        exit_code = proc.returncode
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or b"").decode(errors="replace") + (
            exc.stderr or b""
        ).decode(errors="replace")
        exit_code = None
        timed_out = True
    elapsed = time.time() - start
    proxy.shutdown()
    log = RESULTS / f"{target['name']}-{tool}.log"
    log.write_text(output)
    hit, detail = detected(tool, output)
    result = {
        "target": target["name"],
        "app": target["app"],
        "vulnerable": target["vulnerable"],
        "tool": tool,
        "detected": hit,
        "detail": detail,
        "requests": proxy.count,
        "seconds": round(elapsed, 1),
        "exit_code": exit_code,
        "timed_out": timed_out,
        "log": str(log.relative_to(ROOT)),
    }
    print(json.dumps(result), flush=True)
    return result


def main():
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="comma-separated target names")
    ap.add_argument("--tools", default="sqlhound,sqlmap,ghauri")
    args = ap.parse_args()
    targets = TARGETS
    if args.only:
        wanted = set(args.only.split(","))
        targets = [t for t in TARGETS if t["name"] in wanted]
    RESULTS.mkdir(parents=True, exist_ok=True)
    results = []
    for target in targets:
        for tool in args.tools.split(","):
            results.append(run_one(target, tool))
    (RESULTS / "results.json").write_text(json.dumps(results, indent=2))
    print("WROTE", RESULTS / "results.json")


if __name__ == "__main__":
    main()
