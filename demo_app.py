#!/usr/bin/env python3
"""
Deliberately vulnerable local app for testing scanner.py.

Only binds to 127.0.0.1. Two endpoints:
  /vulnerable?id=1  -> unsafe SQL (injectable)
  /safe?id=1        -> parameterized SQL (should be clean)

Run:
    python demo_app.py
Then in another terminal:
    python scanner.py "http://127.0.0.1:8000/vulnerable?id=1"
"""

import argparse
import html
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

USERS = [
    (1, "alice", "admin"),
    (2, "bob", "user"),
    (3, "carol", "analyst"),
]

connection = sqlite3.connect(":memory:", check_same_thread=False)
db_lock = threading.Lock()

with db_lock:
    connection.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT)")
    connection.executemany("INSERT INTO users (id, name, role) VALUES (?, ?, ?)", USERS)
    connection.commit()


def query(sql, params=()):
    with db_lock:
        return connection.execute(sql, params).fetchall()


class Handler(BaseHTTPRequestHandler):
    server_version = "DemoApp/1.0"

    def log_message(self, fmt, *args):
        pass  # keep the console quiet

    def do_GET(self):
        parts = urlsplit(self.path)
        params = parse_qs(parts.query, keep_blank_values=True)

        if parts.path == "/":
            self.send_page(200, "Home", """
                <p>This app is intentionally vulnerable. Use it to test the scanner locally.</p>
                <ul>
                  <li><a href="/vulnerable?id=1">/vulnerable?id=1</a> (injectable)</li>
                  <li><a href="/safe?id=1">/safe?id=1</a> (safe)</li>
                </ul>
            """)
        elif parts.path == "/vulnerable":
            user_id = params.get("id", ["1"])[0]
            sql = f"SELECT id, name, role FROM users WHERE id = '{user_id}'"
            self.lookup(sql, "Vulnerable endpoint")
        elif parts.path == "/safe":
            user_id = params.get("id", ["1"])[0]
            self.lookup(
                "SELECT id, name, role FROM users WHERE id = ?",
                "Safe endpoint",
                [user_id],
                safe=True,
            )
        else:
            self.send_page(404, "Not found", "<p>Unknown page.</p>")

    def lookup(self, sql, title, params=(), safe=False):
        try:
            rows = query(sql, params)
        except sqlite3.Error as exc:
            if safe:
                message = "<p class='error'>The query could not be completed.</p>"
            else:
                message = (
                    "<div class='error'>SQL error: "
                    f"sqlite3.{type(exc).__name__}: {html.escape(str(exc))}</div>"
                )
            self.send_page(500, title, message)
            return

        if rows:
            rows_html = "".join(
                "<tr>" + "".join(f"<td>{html.escape(str(value))}</td>" for value in row) + "</tr>"
                for row in rows
            )
            body = (
                "<table><tr><th>id</th><th>name</th><th>role</th></tr>"
                + rows_html
                + "</table>"
            )
        else:
            body = "<p>No results.</p>"

        self.send_page(200, title, body)

    def send_page(self, status, title, body):
        page = f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: Arial, sans-serif; max-width: 700px; margin: 40px auto; padding: 0 16px; }}
  h1 {{ color: #26346b; }}
  table {{ border-collapse: collapse; margin-top: 14px; width: 100%; }}
  th, td {{ border: 1px solid #ccc; padding: 7px 10px; text-align: left; }}
  th {{ background: #eef1f8; }}
  .error {{ background: #fff1f0; border: 1px solid #ffb4ab; padding: 10px; color: #8a1c14; }}
</style>
</head>
<body>
  <h1>Demo Shop</h1>
  <p><a href="/">Home</a> | <a href="/vulnerable?id=1">Vulnerable</a> | <a href="/safe?id=1">Safe</a></p>
  <h2>{html.escape(title)}</h2>
  {body}
  <p style="color:#777;font-size:13px">Intentionally vulnerable. Local lab use only.</p>
</body>
</html>"""
        data = page.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    parser = argparse.ArgumentParser(description="Vulnerable local demo app")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Demo app running at http://127.0.0.1:{args.port}")
    print(f"  Vulnerable: http://127.0.0.1:{args.port}/vulnerable?id=1")
    print(f"  Safe      : http://127.0.0.1:{args.port}/safe?id=1")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
