# /// script
# requires-python = ">=3.11"
# ///
"""Sign Keycloak admins into Sonarr, Radarr, and Prowlarr for the home Caddy.

Caddy sends GET /login of an arr app here, after its Keycloak admin check, with header X-Arr-App set by the route.
This posts the app's login form on the server and hands the app's session cookie to the browser, so the password
never leaves this container. Opened directly, the apps still show their own login form.

Passwords come from the environment (<APP>_PASSWORD, user <APP>_USERNAME or admin), loaded by systemd from
/etc/caddy/caddy.env. Listens on 127.0.0.1:6390 only.
"""

import http.client
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APPS = {
    "sonarr": ("sonarr.internal", 8989),
    "radarr": ("radarr.internal", 7878),
    "prowlarr": ("prowlarr.internal", 9696),
}


def safe_return_url(value: str) -> str:
    """Only paths on the same site, and never back to the login page."""
    if not value.startswith("/") or value.startswith("//") or value.startswith("/\\"):
        return "/"
    if urllib.parse.urlsplit(value).path.rstrip("/") in ("/login", "/logout"):
        return "/"
    return value


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        app = self.headers.get("X-Arr-App", "")
        url = urllib.parse.urlsplit(self.path)
        if app not in APPS or url.path != "/login":
            self.send_error(404)
            return
        host, port = APPS[app]
        query = urllib.parse.parse_qs(url.query)
        password = os.environ.get(f"{app.upper()}_PASSWORD")

        # After a failed attempt, or without a password, show the app's own form.
        if password and "loginFailed" not in query:
            return_url = safe_return_url(query.get("returnUrl", ["/"])[0])
            body = urllib.parse.urlencode({
                "username": os.environ.get(f"{app.upper()}_USERNAME", "admin"),
                "password": password,
                "rememberMe": "true",
            })
            conn = http.client.HTTPConnection(host, port, timeout=10)
            try:
                conn.request("POST", "/login?" + urllib.parse.urlencode({"returnUrl": return_url}), body,
                             {"Content-Type": "application/x-www-form-urlencoded"})
                resp = conn.getresponse()
                resp.read()
                cookies = resp.headers.get_all("Set-Cookie") or []
                location = resp.headers.get("Location", "")
            finally:
                conn.close()
            if resp.status == 302 and cookies and "loginFailed" not in location:
                self.log_message("%s: signed in", app)
                self.send_response(302)
                self.send_header("Location", return_url)
                for cookie in cookies:
                    self.send_header("Set-Cookie", cookie)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.log_message("%s: sign-in failed (HTTP %s), showing the form", app, resp.status)

        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request("GET", self.path)
            resp = conn.getresponse()
            page = resp.read()
        finally:
            conn.close()
        self.send_response(resp.status)
        for name in ("Content-Type", "Cache-Control"):
            if resp.headers.get(name):
                self.send_header(name, resp.headers[name])
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, format, *args):
        sys.stderr.write(format % args + "\n")


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 6390), Handler).serve_forever()
