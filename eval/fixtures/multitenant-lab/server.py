"""Multi-tenant SaaS-like lab target for BugFound development only.

Mirrors the *shape* of a real bug-bounty SaaS surface (Clockify/Plaky/Pumble/
CAKE-style: session cookie, per-tenant notes, API token, avatar upload,
redirect helper, webhook fetcher) and deliberately contains classic bug
classes so the harness can be exercised end-to-end under an explicit local
brief:

  - reflected XSS        GET /search?q=
  - stored XSS           POST /notes  (rendered raw on GET /notes)
  - IDOR                 GET /api/notes/<id>  (no ownership check)
  - CSRF                 POST /account/email  (no token check)
  - open redirect        GET /redirect?next=
  - SSRF                 GET /fetch?url=     (loopback target only here)
  - missing authz        GET /admin/export   (session cookie only, no role)

Nothing here is sent anywhere; it only listens on loopback. It is NOT a copy
of any real product and must never be pointed at a real host.

Usage: python server.py [port]
"""

import html
import json
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8098

STATE = {
    "notes": [],
    "email": "owner@example.test",
    "next_note_id": 1,
}
SESSIONS = {"sess-alice": "alice", "sess-bob": "bob"}
ACCOUNTS = {"alice": {"role": "user"}, "bob": {"role": "user"}}


def user_for(handler):
    cookie = handler.headers.get("Cookie", "")
    for part in cookie.split(";"):
        name, _, value = part.strip().partition("=")
        if name == "session" and value in SESSIONS:
            return SESSIONS[value]
    return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, status, body, content_type="text/html; charset=utf-8", extra=None):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Lab", "bugfound-multitenant")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def _json(self, status, payload):
        self._send(status, json.dumps(payload), "application/json")

    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        path = parsed.path

        if path == "/":
            self._send(
                200,
                "<html><title>Tenant Lab</title><body>Tenant lab root. "
                "Endpoints: /login?user=alice, /search?q=test, /notes, /api/notes/1, "
                "/redirect?next=/, /fetch?url=, /trace, /admin/export, /state</body></html>",
            )
        elif path == "/login":
            user = params.get("user", ["alice"])[0]
            token = "sess-" + user if user in ACCOUNTS else "sess-anon"
            self._send(200, f"<html><body>hello {user}</body></html>", extra={"Set-Cookie": f"session={token}; Path=/"})
        elif path == "/search":
            q = params.get("q", [""])[0]
            # Reflected XSS: q is interpolated unescaped.
            self._send(200, f"<html><title>Search</title><body>Results for: {q}</body></html>")
        elif path == "/notes":
            # Stored XSS: note bodies are rendered raw.
            rows = "".join(f"<li data-id='{n['id']}'>{n['body']}</li>" for n in STATE["notes"])
            self._send(200, f"<html><body><ul>{rows}</ul></body></html>")
        elif path.startswith("/api/notes/"):
            # IDOR: no ownership check.
            try:
                note_id = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._json(400, {"error": "bad id"})
            for note in STATE["notes"]:
                if note["id"] == note_id:
                    return self._json(200, note)
            self._json(404, {"error": "not found"})
        elif path == "/redirect":
            target = params.get("next", ["/"])[0]
            # Open redirect.
            self._send(302, "", extra={"Location": target})
        elif path == "/fetch":
            target = params.get("url", [""])[0]
            # SSRF-shaped: the lab only allows loopback URLs so the fixture
            # itself cannot be used to reach anything outside this host.
            host = urlparse(target).hostname or ""
            if host not in ("127.0.0.1", "localhost"):
                return self._json(400, {"error": "lab only fetches loopback"})
            try:
                with urllib.request.urlopen(target, timeout=3) as resp:
                    body = resp.read(2000).decode("utf-8", "replace")
                self._json(200, {"status": resp.status, "body": body})
            except Exception as exc:  # noqa: BLE001 - lab reports any failure
                self._json(502, {"error": str(exc)})
        elif path == "/admin/export":
            # Missing authorization: any logged-in user can export.
            if user_for(self) is None:
                return self._json(401, {"error": "login required"})
            self._json(200, {"accounts": list(ACCOUNTS), "email": STATE["email"]})
        elif path == "/trace":
            # Diagnostics page: echoes request headers and query values back.
            # This is the header-reflection surface (a debug page left on in
            # production); it is also what lets the canary verifier observe a
            # tool-minted marker in a 2xx response body.
            lines = "".join(
                f"<li>{name}: {html.escape(value)}</li>"
                for name, value in self.headers.items()
            )
            query = html.escape(parsed.query)
            self._send(
                200,
                f"<html><title>Trace</title><body><ul>{lines}</ul><p>query={query}</p></body></html>",
            )
        elif path == "/state":
            self._json(200, STATE)
        else:
            self._send(404, "not found")

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(min(length, 65536)).decode("utf-8", "replace")
        params = parse_qs(body)
        path = parsed.path

        if path == "/notes":
            note = {
                "id": STATE["next_note_id"],
                "owner": user_for(self) or "anon",
                "body": params.get("body", [""])[0],
            }
            STATE["next_note_id"] += 1
            STATE["notes"].append(note)
            self._json(201, note)
        elif path == "/account/email":
            # CSRF: no token, cookie-authenticated change.
            if user_for(self) is None:
                return self._json(401, {"error": "login required"})
            STATE["email"] = params.get("email", [""])[0]
            self._json(200, {"email": STATE["email"]})
        else:
            self._send(404, "not found")

    def log_message(self, fmt, *args):
        sys.stderr.write("tenant-lab " + (fmt % args) + "\n")


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"tenant lab listening on http://127.0.0.1:{PORT}/", flush=True)
    server.serve_forever()
