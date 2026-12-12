#!/usr/bin/env python3
"""Local vulnerable lab for sqlhound. Simulated behaviour, no real database.

HTTP:   python3 lab/lab.py
HTTPS:  python3 lab/lab.py --port 18443 --cert /tmp/cert.pem --key /tmp/key.pem
"""
import argparse
from html import escape
import json
import re
import sqlite3
import ssl
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, unquote


class Handler(BaseHTTPRequestHandler):
    stored_profiles = []
    dynamic_counter = 0

    def log_message(self, *args):
        pass

    def send_json(self, status, obj):
        data = json.dumps(obj, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def search(self, q):
        q = str(q)
        if "SLEEP(2)" in q:
            time.sleep(2)
        if "' AND '1'='2" in q or "AND 1=2" in q:
            return self.send_json(200, {"count": 0, "results": []})
        if "' AND '1'='1" in q or "AND 1=1" in q:
            return self.send_json(200, {"count": 3, "results": ["alpha", "beta", "gamma"]})
        if "'" in q or '"' in q:
            return self.send_json(500, {"error": "You have an error in your SQL syntax near quote"})
        return self.send_json(200, {"count": 3, "results": ["alpha", "beta", "gamma"]})

    def like_search(self, q, safe):
        """Real SQLite LIKE search, Juice Shop shape:
        ((name LIKE '%q%' OR description LIKE '%q%') AND deletedAt IS NULL).
        Plain ' AND '1'='1 pairs never close this context."""
        db = sqlite3.connect(":memory:")
        db.execute(
            "CREATE TABLE products (name TEXT, description TEXT, deletedAt TEXT)"
        )
        db.executemany(
            "INSERT INTO products VALUES (?, ?, NULL)",
            [
                ("Apple Juice", "classic"),
                ("Apple Pomace", "pressings"),
                ("Orange Juice", "citrus"),
            ],
        )
        try:
            if safe:
                rows = db.execute(
                    "SELECT name FROM products WHERE ((name LIKE ? OR description LIKE ?) AND deletedAt IS NULL) ORDER BY name",
                    (f"%{q}%", f"%{q}%"),
                ).fetchall()
            else:
                rows = db.execute(
                    f"SELECT name FROM products WHERE ((name LIKE '%{q}%' OR description LIKE '%{q}%') AND deletedAt IS NULL) ORDER BY name"
                ).fetchall()
        except sqlite3.Error as exc:
            return self.send_json(500, {"error": f"SQL syntax error: {exc}"})
        names = [r[0] for r in rows]
        return self.send_json(200, {"count": len(names), "results": names})

    def sqlite_surface(self, template, q):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE products (id INTEGER, name TEXT)")
        db.executemany("INSERT INTO products VALUES (?, ?)",
                       [(1, "apple"), (2, "banana"), (3, "cherry")])
        try:
            rows = db.execute(template.format(q=q)).fetchall()
        except sqlite3.Error as exc:
            return self.send_json(500, {"error": f"SQL syntax error: {exc}"})
        names = [r[0] for r in rows]
        return self.send_json(200, {"count": len(names), "results": names})

    def deep_search(self, kind, q):
        """Real SQLite surfaces for --deep payload families:
        or-search (non-matching baseline), dq-search (double-quoted
        context), waf-search (space-AND/OR filter, comment-space passes)."""
        if kind == "waf" and (" AND " in q or " OR " in q):
            return self.send_json(403, {"error": "blocked by WAF"})
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE products (name TEXT)")
        db.executemany(
            "INSERT INTO products VALUES (?)",
            [("apple",), ("banana",), ("orange",)],
        )
        template = {
            "or": "SELECT name FROM products WHERE name='{q}'",
            "dq": 'SELECT name FROM products WHERE name="{q}"',
            "waf": "SELECT name FROM products WHERE name='{q}'",
        }[kind]
        try:
            rows = db.execute(template.format(q=q)).fetchall()
        except sqlite3.Error as exc:
            return self.send_json(500, {"error": f"SQL syntax error: {exc}"})
        names = [r[0] for r in rows]
        return self.send_json(200, {"count": len(names), "results": names})

    def timing_search(self, kind, q):
        """Per-DBMS timing surfaces. pg/mssql simulated by marker,
        sqlite is real: the payload's RANDOMBLOB expression does the
        work inside a real query."""
        if kind == "sqlite":
            db = sqlite3.connect(":memory:")
            db.execute("CREATE TABLE products (name TEXT)")
            db.execute("INSERT INTO products VALUES ('apple')")
            try:
                rows = db.execute(
                    f"SELECT name FROM products WHERE name='{q}'"
                ).fetchall()
            except sqlite3.Error as exc:
                return self.send_json(500, {"error": f"SQL syntax error: {exc}"})
            names = [r[0] for r in rows]
            return self.send_json(200, {"count": len(names), "results": names})
        marker = {"pg": "pg_sleep(2)", "mssql": "WAITFOR DELAY '0:0:2'"}[kind]
        if marker in q:
            time.sleep(2)
        return self.send_json(200, {"count": 1, "results": ["apple"]})

    def product(self, pid):
        """Real SQLite REST id surface: numeric path parameter."""
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE products (id INTEGER, name TEXT)")
        db.executemany("INSERT INTO products VALUES (?, ?)",
                       [(1, "apple"), (2, "banana"), (3, "orange")])
        try:
            rows = db.execute(
                f"SELECT name FROM products WHERE id={pid}").fetchall()
        except sqlite3.Error as exc:
            return self.send_json(500, {"error": f"SQL syntax error: {exc}"})
        names = [r[0] for r in rows]
        return self.send_json(200, {"count": len(names), "results": names})

    def invoices(self, sort):
        sort = str(sort)
        rows = [
            {"id": 1, "total": 30, "createdAt": "2026-01-01"},
            {"id": 2, "total": 10, "createdAt": "2026-01-02"},
            {"id": 3, "total": 20, "createdAt": "2026-01-03"},
        ]
        if "CASE WHEN 1=1" in sort:
            return self.send_json(200, {"count": 3, "results": rows})
        if "CASE WHEN 1=2" in sort:
            return self.send_json(200, {"count": 3, "results": list(reversed(rows))})
        if sort in ("createdAt", "id"):
            return self.send_json(200, {"count": 3, "results": rows})
        if sort == "total":
            return self.send_json(200, {"count": 3, "results": sorted(rows, key=lambda r: r["total"])})
        return self.send_json(400, {"error": f"unknown column {sort}"})

    def orm_search(self, params):
        """ORM-leak simulation: operator/lookup filters are interpreted,
        plain strings are literal (no SQLi here, isolating the ORM oracle)."""
        scope = params.get("filter") if isinstance(params.get("filter"), dict) else params
        conditions = []

        def check(op, value):
            if op != "in":
                value = str(value)
            if op in ("$eq", "equals", "__exact"):
                return value == "books"
            if op in ("$ne", "not"):
                return value != "books"
            if op in ("contains", "__contains"):
                return value in "books"
            if op == "startsWith":
                return "books".startswith(value)
            if op == "in":
                return isinstance(value, list) and "books" in value
            return False

        q = scope.get("q", params.get("q", "books"))
        if isinstance(q, dict):
            for op, value in q.items():
                conditions.append(check(op, value))
        elif q is not None:
            conditions.append(str(q) == "books")
        if isinstance(scope.get("OR"), list):
            conditions.append(any(
                isinstance(item, dict) and str(item.get("q")) == "books"
                for item in scope["OR"]))
        if "q::text" in scope:
            conditions.append(str(scope["q::text"]) == "books")
        for suffix in ("__exact", "__contains"):
            if f"q{suffix}" in scope:
                conditions.append(check(suffix, scope[f"q{suffix}"]))
        for key, value in params.items():
            if key.startswith("q[") and key.endswith("]"):
                conditions.append(check(key[2:-1], value))
        if conditions and all(conditions):
            return self.send_json(200, {"count": 3, "results": ["alpha", "beta", "gamma"]})
        return self.send_json(200, {"count": 0, "results": []})

    def orders(self, params):
        """Relational ORM simulation: filtering through customer.email is
        interpreted even though email is never exposed in the response."""
        canary = "alice@example.test"
        conditions = []

        def check(op, value):
            value = str(value)
            if op in ("$eq", "equals", "__exact"):
                return value == canary
            if op in ("$ne", "not"):
                return value != canary
            if op in ("contains", "__contains"):
                return value in canary
            return False

        scopes = [params]
        if isinstance(params.get("filter"), dict):
            scopes.append(params["filter"])
        for scope in scopes:
            customer = scope.get("customer")
            if isinstance(customer, dict) and isinstance(customer.get("email"), dict):
                for op, value in customer["email"].items():
                    conditions.append(check(op, value))
            for suffix in ("__exact", "__contains"):
                key = f"customer__email{suffix}"
                if key in scope:
                    conditions.append(check(suffix, scope[key]))
        for key, value in params.items():
            if key.startswith("customer[email][") and key.endswith("]"):
                conditions.append(check(key[len("customer[email]["):-1], value))
        if all(conditions):
            return self.send_json(200, {"count": 2, "results": [
                {"id": 1, "status": "paid"}, {"id": 2, "status": "paid"}]})
        return self.send_json(200, {"count": 0, "results": []})

    def tenant_orders(self, params, cookie, scoped):
        """Multi-tenant simulation. Session decides the tenant; the
        customer.email relation filter is interpreted. Unscoped variant
        returns the other tenant's orders (cross-tenant leak); scoped
        variant ANDs the filter with the session tenant."""
        tenants = {
            "session=tenant-a": ("alice@example.test",
                                 [{"id": 1, "status": "paid"}, {"id": 2, "status": "paid"}]),
            "session=tenant-b": ("bob@example.test",
                                 [{"id": 3, "status": "paid"}, {"id": 4, "status": "paid"}]),
        }
        session = next((v for k, v in tenants.items() if k in cookie), None)
        if session is None:
            return self.send_json(401, {"error": "unauthorized"})
        own_email, own_rows = session

        def matches(op, value, email):
            value = str(value)
            if op in ("$eq", "equals", "__exact"):
                return value == email
            if op in ("$ne", "not"):
                return value != email
            if op in ("contains", "__contains"):
                return value in email
            return False

        filters = []
        scopes = [params]
        if isinstance(params.get("filter"), dict):
            scopes.append(params["filter"])
        for scope in scopes:
            customer = scope.get("customer")
            if isinstance(customer, dict) and isinstance(customer.get("email"), dict):
                filters.extend(customer["email"].items())
            for suffix in ("__exact", "__contains"):
                key = f"customer__email{suffix}"
                if key in scope:
                    filters.append((suffix, scope[key]))
        for key, value in params.items():
            if key.startswith("customer[email][") and key.endswith("]"):
                filters.append((key[len("customer[email]["):-1], value))

        if not filters:
            return self.send_json(200, {"count": len(own_rows), "results": own_rows})
        rows = []
        for email, tenant_rows in tenants.values():
            if scoped and email != own_email:
                continue
            if all(matches(op, value, email) for op, value in filters):
                rows.extend(tenant_rows)
        return self.send_json(200, {"count": len(rows), "results": rows})

    def graphql(self, params):
        """GraphQL simulation: variables flow into the same vulnerable
        resolvers; responses use the {data}/{errors} envelope."""
        query = str(params.get("query", ""))
        variables = params.get("variables") if isinstance(params.get("variables"), dict) else {}

        if "__schema" in query:
            def tref(kind, name):
                return {"kind": kind, "name": name, "ofType": None}
            def field(name, args, type_name):
                return {"name": name, "args": args, "type": tref("OBJECT", type_name)}
            def arg(name):
                return {"name": name, "defaultValue": None, "type": tref("SCALAR", "String")}
            def scalar_field(name, type_name="String"):
                return {"name": name, "args": [], "type": tref("SCALAR", type_name)}
            return self.send_json(200, {"data": {"__schema": {
                "queryType": {"name": "Query"},
                "types": [
                    {"name": "Query", "kind": "OBJECT", "fields": [
                        field("search", [arg("q")], "SearchResult"),
                        field("invoices", [arg("sort")], "Invoice"),
                        field("safe", [arg("q")], "SafeResult"),
                        {"name": "products", "args": [
                            {"name": "where", "defaultValue": None,
                             "type": tref("INPUT_OBJECT", "ProductWhereInput")},
                            {"name": "orderBy", "defaultValue": None,
                             "type": tref("INPUT_OBJECT", "ProductOrderInput")},
                        ], "type": tref("OBJECT", "Product")},
                    ], "inputFields": None, "enumValues": None},
                    {"name": "SearchResult", "kind": "OBJECT", "fields": [
                        scalar_field("id", "ID"), scalar_field("title"),
                    ], "inputFields": None, "enumValues": None},
                    {"name": "Invoice", "kind": "OBJECT", "fields": [
                        scalar_field("id", "ID"), scalar_field("total", "Int"),
                        scalar_field("createdAt"),
                    ], "inputFields": None, "enumValues": None},
                    {"name": "SafeResult", "kind": "OBJECT", "fields": [
                        scalar_field("value"),
                    ], "inputFields": None, "enumValues": None},
                    {"name": "Product", "kind": "OBJECT", "fields": [
                        scalar_field("id", "ID"), scalar_field("name"),
                    ], "inputFields": None, "enumValues": None},
                    {"name": "ProductWhereInput", "kind": "INPUT_OBJECT",
                     "fields": None, "enumValues": None,
                     "inputFields": [
                         {"name": "name_contains", "defaultValue": None,
                          "type": tref("SCALAR", "String")}]},
                    {"name": "ProductOrderInput", "kind": "INPUT_OBJECT",
                     "fields": None, "enumValues": None,
                     "inputFields": [
                         {"name": "sort", "defaultValue": None,
                          "type": tref("SCALAR", "String")}]},
                    {"name": "String", "kind": "SCALAR", "fields": None,
                     "inputFields": None, "enumValues": None},
                    {"name": "ID", "kind": "SCALAR", "fields": None,
                     "inputFields": None, "enumValues": None},
                    {"name": "Int", "kind": "SCALAR", "fields": None,
                     "inputFields": None, "enumValues": None},
                ],
            }}})

        def inline_arg(field_name, arg_name):
            match = re.search(
                field_name + r"\s*\([^)]*" + arg_name + r"\s*:\s*(\"(?:\\.|[^\"\\])*\")",
                query,
            )
            if not match:
                return None
            try:
                return json.loads(match.group(1))
            except json.JSONDecodeError:
                return None

        def data(field, payload):
            return self.send_json(200, {"data": {field: payload}})

        def error(message):
            return self.send_json(200, {"errors": [{"message": message}], "data": None})

        if "invoices" in query:
            sort = variables.get("sort", inline_arg("invoices", "sort") or "createdAt")
            if isinstance(variables.get("options"), dict):
                sort = variables["options"].get("sort", sort)
            sort = str(sort)
            rows = [
                {"id": 1, "total": 30, "createdAt": "2026-01-01"},
                {"id": 2, "total": 10, "createdAt": "2026-01-02"},
                {"id": 3, "total": 20, "createdAt": "2026-01-03"},
            ]
            if "CASE WHEN 1=1" in sort:
                return data("invoices", rows)
            if "CASE WHEN 1=2" in sort:
                return data("invoices", list(reversed(rows)))
            if sort in ("createdAt", "id"):
                return data("invoices", rows)
            if sort == "total":
                return data("invoices", sorted(rows, key=lambda r: r["total"]))
            return error(f"unknown column {sort}")

        if "orders" in query:
            canary = "alice@example.test"
            conditions = []
            customer = variables.get("customer")
            if isinstance(customer, dict) and isinstance(customer.get("email"), dict):
                for op, value in customer["email"].items():
                    value = str(value)
                    if op in ("$eq", "equals"):
                        conditions.append(value == canary)
                    elif op in ("$ne", "not"):
                        conditions.append(value != canary)
                    elif op == "contains":
                        conditions.append(value in canary)
            for suffix in ("__exact", "__contains"):
                key = f"customer__email{suffix}"
                if key in variables:
                    value = str(variables[key])
                    conditions.append(value == canary if suffix == "__exact" else value in canary)
            if all(conditions):
                return data("orders", [{"id": 1, "status": "paid"}, {"id": 2, "status": "paid"}])
            return data("orders", [])

        if "products" in query:
            # where/orderBy input objects: nested inline strings flow
            # into LIKE and ORDER BY like a real resolver would.
            def nested(key):
                m = re.search(key + r'\s*:\s*("(?:\\.|[^"\\])*")', query)
                return json.loads(m.group(1)) if m else ""
            name_q = nested("name_contains")
            sort = nested("sort") or "createdAt"
            rows = [{"id": 1, "name": "alpha"}, {"id": 2, "name": "beta"}]
            if "CASE WHEN 1=2" in sort:
                rows = list(reversed(rows))
            elif sort not in ("createdAt", "id", "name") and "CASE WHEN 1=1" not in sort:
                return error(f"unknown column {sort}")
            if "' AND '1'='2" in name_q or "AND 1=2" in name_q:
                return data("products", [])
            if "'" in name_q and "AND '1'='1" not in name_q and "AND 1=1" not in name_q:
                return error("You have an error in your SQL syntax near quote")
            return data("products", rows)

        if "safe" in query:
            return data("safe", ["alpha", "beta", "gamma"])

        q = variables.get("q", inline_arg("search", "q") or "")
        if isinstance(variables.get("filter"), dict) and "q" in variables["filter"]:
            q = variables["filter"]["q"]
        q = str(q)
        if "SLEEP(2)" in q:
            time.sleep(2)
        if "' AND '1'='2" in q or "AND 1=2" in q:
            return data("search", [])
        if "' AND '1'='1" in q or "AND 1=1" in q:
            return data("search", ["alpha", "beta", "gamma"])
        if "'" in q or '"' in q:
            return error("You have an error in your SQL syntax near quote")
        return data("search", ["alpha", "beta", "gamma"])

    def admin_report(self, params, safe):
        """Second-order simulation: stored profile names are interpolated
        into the report query (vulnerable) or bound literally (safe)."""
        owner = str(params.get("owner", ""))
        rows = []
        for name in Handler.stored_profiles:
            if not name.startswith(owner):
                continue
            if safe:
                rows.append({"name": name})
                continue
            suffix = name[len(owner):]
            if "AND '1'='2" in suffix:
                continue
            if "'" in suffix and "AND '1'='1" not in suffix:
                return self.send_json(500, {"error": "You have an error in your SQL syntax near quote"})
            rows.append({"name": owner})
        return self.send_json(200, {"count": len(rows), "results": rows})

    def report_page(self, safe):
        """Canary-graph trigger surface: an admin page listing every stored
        profile name. Vulnerable variant interpolates the stored name into
        the report query (false condition drops the row, a bare quote
        breaks the query); safe variant binds it literally."""
        rows = []
        for name in Handler.stored_profiles:
            if not safe:
                if "AND '1'='2" in name:
                    continue
                if "'" in name and "AND '1'='1" not in name:
                    return self.send_json(500, {"error": "You have an error in your SQL syntax near quote"})
            rows.append(f"<li>{escape(name)}</li>")
        return self.send_html(
            "<html><body><h1>Stored profiles</h1><ul>"
            + "".join(rows)
            + "</ul></body></html>"
        )

    def dynamic_search(self, q):
        """Volatile-content simulation: timestamp, request id and rotating
        banner change every response; the boolean oracle still applies."""
        Handler.dynamic_counter += 1
        n = Handler.dynamic_counter
        volatile = {
            "ts": 1765000000 + n * 137,
            "request_id": f"{n * 2654435761 % (16 ** 16):016x}",
            "banner": "alpha" if n % 2 else "beta",
        }
        q = str(q)
        if "' AND '1'='2" in q or "AND 1=2" in q:
            return self.send_json(200, {"count": 0, "results": [], **volatile})
        if "'" in q and "AND '1'='1" not in q and "AND 1=1" not in q:
            return self.send_json(500, {"error": "You have an error in your SQL syntax near quote", **volatile})
        return self.send_json(200, {"count": 3, "results": ["alpha", "beta", "gamma"], **volatile})

    def route(self, path, params, cookie=""):
        if path == "/robots.txt":
            host = self.headers.get("Host", "127.0.0.1")
            return self.send_html(
                f"User-agent: *\nDisallow: /hidden-search\n"
                f"Sitemap: http://{host}/sitemap.xml\n")
        if path == "/sitemap.xml":
            host = self.headers.get("Host", "127.0.0.1")
            return self.send_html(
                f"<urlset><url><loc>http://{host}/hidden-search?q=books</loc></url></urlset>")
        if path == "/postgrest":
            orv = params.get("or", "")
            if "id.gt.0" in orv:
                return self.send_json(200, {"count": 3, "results": ["a", "b", "c"]})
            return self.send_json(200, {"count": 1, "results": ["a"]})
        if path == "/error-pg":
            q = params.get("q", "")
            m = re.search(r"CAST\('(sh[0-9a-f]+)' AS int\)", q)
            if m:
                return self.send_json(500, {"error":
                    f'PostgreSQL invalid input syntax for integer: "{m.group(1)}"'})
            if "'" in q:
                return self.send_json(500, {"error": "PostgreSQL syntax error"})
            return self.send_json(200, {"count": 1, "results": ["apple"]})
        if path == "/union-search":
            q = params.get("q", "")
            m = re.search(r"ORDER BY (\d+)", q)
            if m:
                if int(m.group(1)) > 3:
                    return self.send_json(500, {"error": "SQL syntax error: ordinal out of range"})
                return self.send_json(200, {"count": 1, "results": ["apple"]})
            m = re.search(r"UNION ALL SELECT (.+?)--", q)
            if m:
                cols = [c.strip() for c in m.group(1).split(",")]
                if len(cols) != 3:
                    return self.send_json(500, {"error": "SQL syntax error: column count"})
                row = [c.strip("'") if c.startswith("'") else None for c in cols]
                return self.send_json(200, {"count": 1, "results": row})
            if "'" in q:
                return self.send_json(500, {"error": "SQL syntax error"})
            return self.send_json(200, {"count": 1, "results": ["apple"]})
        if path == "/paren-search":
            return self.sqlite_surface(
                "SELECT name FROM products WHERE (name='{q}') ORDER BY name",
                params.get("q", ""))
        if path == "/sort-backtick":
            return self.sqlite_surface(
                "SELECT name FROM products ORDER BY `{q}`",
                params.get("sort", "name"))
        if path == "/sort-alias":
            return self.sqlite_surface(
                "SELECT name FROM products ORDER BY {q}",
                params.get("sort", "name"))
        if path == "/limit-search":
            return self.sqlite_surface(
                "SELECT name FROM products ORDER BY name LIMIT {q}",
                params.get("limit", "3"))
        if path == "/ai-search":
            # Text-to-SQL mock: generated SQL honors injected condition.
            q = params.get("q", "")
            if "where 1=2" in q or "exclude every row" in q:
                return self.send_json(200, {"rows": []})
            return self.send_json(200, {"rows": ["alpha", "beta", "gamma"]})
        if path == "/oob-search":
            # Simulated DB-side HTTP callback: any URL in q is fetched.
            q = params.get("q", "")
            m = re.search(r"https?://[^'\s]+", q)
            if m:
                try:
                    import urllib.request as _u
                    _u.urlopen(m.group(0), timeout=2).read()
                except Exception:
                    pass
            return self.send_json(200, {"count": 1, "results": ["apple"]})
        if path == "/login":
            if params.get("user") == "alice" and params.get("pass") == "wonderland" \
                    and params.get("csrf_token") == "lab-csrf":
                body = b"<html><body>Welcome</body></html>"
                self.send_response(200)
                self.send_header("Set-Cookie", "session=auth-session; Path=/")
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            return self.send_html(
                '<form action="/login" method="post">'
                '<input type="hidden" name="csrf_token" value="lab-csrf">'
                '<input name="user"><input type="password" name="pass"></form>')
        if path in ("/login-vuln", "/login-safe"):
            user = params.get("user", "")
            pw = params.get("pass", "")
            conn = sqlite3.connect(":memory:")
            conn.execute("CREATE TABLE users (name TEXT, pass TEXT)")
            conn.execute("INSERT INTO users VALUES ('alice', 'wonderland')")
            if path == "/login-vuln":
                try:
                    rows = conn.execute(
                        f"SELECT name FROM users WHERE name='{user}' AND pass='{pw}'"
                    ).fetchall()
                except sqlite3.Error as exc:
                    return self.send_json(500, {"error": f"SQL syntax error: {exc}"})
                if rows:
                    return self.send_json(200, {"welcome": rows[0][0], "session": "ok"})
                exists = conn.execute(
                    "SELECT 1 FROM users WHERE name=?", (user,)
                ).fetchone()
                if exists:
                    return self.send_json(401, {"error": "wrong password for this account"})
                return self.send_json(401, {"error": "no such user"})
            rows = conn.execute(
                "SELECT name FROM users WHERE name=? AND pass=?", (user, pw)
            ).fetchall()
            if rows:
                return self.send_json(200, {"welcome": rows[0][0], "session": "ok"})
            return self.send_json(401, {"error": "invalid credentials"})
        if path == "/auth-search":
            if "session=auth-session" not in cookie:
                return self.send_json(401, {"error": "unauthorized"})
            return self.search(params.get("q", ""))
        if path in ("/multipart-search", "/xml-search"):
            return self.search(params.get("q", ""))
        if path == "/header-search":
            return self.deep_search("or", self.headers.get("X-Forwarded-For", ""))
        if path == "/cookie-search":
            pref = ""
            for pair in cookie.split(";"):
                if pair.strip().startswith("pref="):
                    pref = pair.strip()[5:]
            from urllib.parse import unquote as _uq
            return self.deep_search("or", _uq(pref))
        if path == "/junk-search":
            # Generic input validation: any weird character 500s,
            # including the junk control. Not SQLi.
            q = params.get("q", "")
            if any(c in q for c in "'\"#!!"):
                return self.send_json(500, {"error": "invalid characters in input"})
            return self.send_json(200, {"count": 1, "results": ["apple"]})
        if path == "/hidden-search":
            return self.search(params.get("q", ""))
        if path.startswith("/orders/"):
            return self.product(unquote(path.rsplit("/", 1)[-1]))
        if path.startswith("/products/"):
            return self.product(unquote(path.rsplit("/", 1)[-1]))
        if path == "/account/logout":
            return self.send_html("<html><body>Logged out.</body></html>")
        if path in ("/dynamic-search", "/api/dynamic-search"):
            return self.dynamic_search(params.get("q", ""))
        if path == "/api/profile":
            Handler.stored_profiles.append(str(params.get("name", "")))
            return self.send_json(201, {"stored": True})
        if path == "/profile":
            # Canary-graph store surface: POST form on /profile stores the
            # name; the confirmation deliberately does not echo it back.
            Handler.stored_profiles.append(str(params.get("name", "")))
            return self.send_html("<html><body>Profile saved.</body></html>")
        if path == "/admin/report-page":
            return self.report_page(safe=False)
        if path == "/admin/report-safe-page":
            return self.report_page(safe=True)
        if path == "/admin/private-report-page":
            # Multi-identity canary-graph surface: only the admin trigger
            # identity sees the stored names; base identity gets 401.
            if "session=admin-session" not in cookie:
                return self.send_json(401, {"error": "unauthorized"})
            return self.report_page(safe=False)
        if path == "/admin/id-report":
            owner = str(params.get("owner", ""))
            rows = []
            for stored in Handler.stored_profiles:
                if not stored.startswith(owner):
                    continue
                suffix = stored[len(owner):]
                if "AND 1=2" in suffix:
                    continue
                if "1/0" in suffix:
                    return self.send_json(500, {"error": "division by zero"})
                rows.append({"id": owner})
            return self.send_json(200, {"count": len(rows), "results": rows})
        if path == "/admin/report":
            return self.admin_report(params, safe=False)
        if path == "/admin/report-safe":
            return self.admin_report(params, safe=True)
        if path == "/graphql":
            return self.graphql(params)
        if path == "/api/private-search":
            if "session=lab-session" not in cookie:
                return self.send_json(401, {"error": "unauthorized"})
            return self.search(params.get("q", ""))
        # Nested JSON shapes: {"filter": {"q": ...}}, {"options": {"sort": ...}}
        if isinstance(params.get("filter"), dict) and "q" in params["filter"]:
            params = {**params, "q": params["filter"]["q"]}
        if isinstance(params.get("options"), dict) and "sort" in params["options"]:
            params = {**params, "sort": params["options"]["sort"]}
        if path in ("/search", "/api/search", "/api/nested-search"):
            return self.search(params.get("q", ""))
        if path == "/like-search":
            return self.like_search(params.get("q", ""), safe=False)
        if path == "/like-safe":
            return self.like_search(params.get("q", ""), safe=True)
        if path in ("/or-search", "/dq-search", "/waf-search"):
            return self.deep_search(path[1:-7], params.get("q", ""))
        if path in ("/timing-pg", "/timing-mssql", "/timing-sqlite"):
            return self.timing_search(path[len("/timing-"):], params.get("q", ""))
        if path in ("/invoices", "/api/invoices", "/api/nested-invoices"):
            return self.invoices(params.get("sort", "createdAt"))
        if path == "/api/orm-search":
            return self.orm_search(params)
        if path == "/api/orders":
            return self.orders(params)
        if path == "/api/tenant-orders":
            return self.tenant_orders(params, cookie, scoped=False)
        if path == "/api/tenant-orders-safe":
            return self.tenant_orders(params, cookie, scoped=True)
        if path in ("/safe", "/api/safe", "/api/nested-safe", "/api/orm-safe", "/api/orders-safe"):
            return self.send_json(200, {"count": 3, "results": ["alpha", "beta", "gamma"]})
        return self.send_json(404, {"error": "not found"})

    def send_html(self, html):
        body = html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_js(self, code):
        body = code.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/javascript; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def app_js(self):
        """SPA bundle surface for API discovery: endpoints only exist in
        the JS, plus OpenAPI and GraphQL references."""
        return self.send_js("""
const API_BASE = '/api';
const GRAPHQL_ENDPOINT = '/graphql';
const OPENAPI_URL = '/openapi.json';
async function search(q) {
  return fetch(`${API_BASE}/search?q=${encodeURIComponent(q)}`);
}
const routes = [{ path: "/orders/:id" }, { path: "/products/:id" }];
async function invoices() {
  return axios.get('/api/invoices?sort=createdAt');
}
""")

    def openapi_doc(self):
        return self.send_json(200, {
            "openapi": "3.0.0",
            "info": {"title": "sqlhound lab", "version": "1.0.0"},
            "paths": {
                "/api/nested-search": {"post": {
                    "requestBody": {"content": {"application/json": {"schema": {
                        "type": "object",
                        "properties": {"filter": {"type": "object", "properties": {
                            "q": {"type": "string", "example": "books"},
                        }}},
                    }}}},
                    "responses": {"200": {"description": "ok"}},
                }},
                "/api/dynamic-search": {"get": {
                    "parameters": [{"name": "q", "in": "query",
                                    "schema": {"type": "string", "example": "books"}}],
                    "responses": {"200": {"description": "ok"}},
                }},
                "/api/safe": {"get": {
                    "parameters": [{"name": "q", "in": "query",
                                    "schema": {"type": "string", "example": "books"}}],
                    "responses": {"200": {"description": "ok"}},
                }},
            },
        })

    def page(self, path):
        if path == "/":
            return self.send_html('''<html><head>
              <script src="/assets/app.js"></script>
            </head><body>
              <a href="/catalog">Catalog</a>
              <a href="/profile">Profile</a>
              <a href="/admin/report-page">Admin report</a>
              <a href="/admin/report-safe-page">Admin report (safe)</a>
              <a href="/admin/private-report-page">Admin private report</a>
              <a href="/invoices?sort=createdAt">Invoices</a>
              <a href="/invoices?sort=total">Invoices by total</a>
              <a href="https://example.com/external?q=books">External</a>
              <a href="mailto:alice@example.test">Mail</a>
              <a href="/style.css">CSS</a>
              <a href="/products/1">Product 1</a>
              <a href="/products/2">Product 2</a>
              <a href="/products/3">Product 3</a>
              <a href="/catalog?page=2">Page 2</a>
              <a href="/catalog?page=3">Page 3</a>
              <a href="/account/logout">Logout</a>
              <form action="/invoices" method="get">
                <select name="sort"><option value="createdAt">date</option>
                <option value="total">total</option></select>
              </form>
            </body></html>''')
        if path == "/catalog":
            return self.send_html('''<html><body>
              <form action="/search" method="get">
                <input type="search" name="q" value="books">
                <input type="submit" value="Search">
              </form>
              <a href="/account">Account</a>
              <a href="/safe-page">Safe</a>
            </body></html>''')
        if path == "/account":
            return self.send_html('''<html><body>
              <form action="/search" method="post">
                <input type="hidden" name="csrf_token" value="lab-csrf">
                <input type="text" name="q" value="books">
                <input type="password" name="password">
                <input type="submit" value="Save">
              </form>
            </body></html>''')
        if path == "/profile":
            return self.send_html('''<html><body>
              <form action="/profile" method="post">
                <input type="hidden" name="csrf_token" value="lab-csrf">
                <label>Display name <input type="text" name="name" value=""></label>
                <input type="submit" value="Save profile">
              </form>
              <a href="/admin/report-page">Admin report</a>
            </body></html>''')
        if path == "/safe-page":
            return self.send_html('''<html><body>
              <form action="/safe" method="get">
                <input type="text" name="q" value="books">
              </form>
            </body></html>''')
        return None

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/assets/app.js":
            return self.app_js()
        if parsed.path == "/openapi.json":
            return self.openapi_doc()
        if parsed.path in ("/", "/catalog", "/account", "/safe-page", "/profile"):
            return self.page(parsed.path)
        qs = parse_qs(parsed.query)
        params = {k: v[0] for k, v in qs.items()}
        self.route(parsed.path, params, self.headers.get("Cookie", ""))

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b""
        content_type = self.headers.get("Content-Type", "")
        if "multipart/form-data" in content_type:
            text = raw.decode("utf-8", "replace")
            params = dict(re.findall(
                r'Content-Disposition: form-data; name="([^"]+)"\r\n\r\n(.*?)\r\n--',
                text, re.S))
        elif "xml" in content_type:
            text = raw.decode("utf-8", "replace")
            m = re.search(r"<q>(.*?)</q>", text, re.S)
            from html import unescape as _un
            params = {"q": _un(m.group(1)) if m else ""}
        elif "application/x-www-form-urlencoded" in content_type:
            qs = parse_qs(raw.decode("utf-8", "replace"))
            params = {k: v[0] for k, v in qs.items()}
        else:
            try:
                params = json.loads(raw or b"{}")
                if not isinstance(params, dict):
                    params = {}
            except json.JSONDecodeError:
                return self.send_json(400, {"error": "invalid json"})
        # Query parameters remain visible alongside a POST body.
        qs = parse_qs(parsed.query)
        for k, v in qs.items():
            params.setdefault(k, v[0])
        self.route(parsed.path, params, self.headers.get("Cookie", ""))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    args = ap.parse_args()

    server = HTTPServer(("127.0.0.1", args.port), Handler)
    if args.cert and args.key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
