# /// script
# requires-python = ">=3.11"
# ///
"""Sign Keycloak users into Seerr (Wantflix) through Jellyfin Quick Connect, for caddy-zfix.

Caddy sends GET /login here after its Keycloak check, with X-Auth-Request-Preferred-Username from oauth2-proxy
(client copies of that header are stripped first). Jellyfin users come from the same Keycloak through the SSO
plugin, so the Keycloak username is the Jellyfin username. This starts a Quick Connect request in Seerr, approves
it in Jellyfin for that user with an API key, finishes it in Seerr, and hands Seerr's session cookie to the
browser. If any step fails, it sends the browser to Seerr's own form (/login?manual=1, which Caddy does not route
here).

JELLYFIN_API_KEY comes from the environment, loaded by systemd from /etc/caddy/caddy.env. Listens on
127.0.0.1:6391 only.
"""

import http.client
import json
import os
import socket
import sys
from typing import Any
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEERR = ("jellyseerr.internal", 5055)
JELLYFIN = ("jellyfin.internal", 8096)
FALLBACK = "/login?manual=1"


class IPv4Connection(http.client.HTTPConnection):
    """jellyfin.internal also has AAAA records that time out from here (1 Jan 2027), and Python does not fall back."""

    def connect(self):
        addr = socket.getaddrinfo(self.host, self.port, socket.AF_INET, socket.SOCK_STREAM)[0][4]
        self.sock = socket.create_connection(addr, self.timeout)


def call(target, method, path, body=None, headers=None) -> tuple[http.client.HTTPResponse, Any]:
    conn = IPv4Connection(*target, timeout=10)
    try:
        conn.request(method, path, json.dumps(body) if body is not None else None,
                     {"Content-Type": "application/json", **(headers or {})})
        resp = conn.getresponse()
        data = resp.read()
    finally:
        conn.close()
    if resp.status >= 300:
        raise RuntimeError(f"{method} {path.split('?')[0]}: HTTP {resp.status}")
    return resp, json.loads(data) if data else None


def jellyfin(method, path) -> Any:
    token = os.environ["JELLYFIN_API_KEY"]
    return call(JELLYFIN, method, path, headers={"Authorization": f'MediaBrowser Token="{token}"'})[1]


def sign_in(username):
    """Return Seerr's Set-Cookie headers for this Keycloak username."""
    users = [u for u in jellyfin("GET", "/Users")
             if u["Name"].casefold() == username.casefold() and not u["Policy"]["IsDisabled"]]
    if len(users) != 1:
        raise RuntimeError(f"{len(users)} enabled Jellyfin users named {username!r}")
    _, request = call(SEERR, "POST", "/api/v1/auth/jellyfin/quickconnect/initiate")
    jellyfin("POST", "/QuickConnect/Authorize?" + urllib.parse.urlencode(
        {"code": request["code"], "userId": users[0]["Id"]}))
    resp, _ = call(SEERR, "POST", "/api/v1/auth/jellyfin/quickconnect/authenticate",
                   {"secret": request["secret"]}, {"X-Forwarded-Proto": "https"})
    cookies = resp.headers.get_all("Set-Cookie") or []
    if not cookies:
        raise RuntimeError("Seerr set no session cookie")
    return cookies


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if urllib.parse.urlsplit(self.path).path != "/login":
            self.send_error(404)
            return
        username = self.headers.get("X-Auth-Request-Preferred-Username", "")
        cookies, location = [], FALLBACK
        if username:
            try:
                cookies, location = sign_in(username), "/"
                self.log_message("%s: signed in", username)
            except Exception as e:
                self.log_message("%s: sign-in failed (%s), showing the form", username, e)
        else:
            self.log_message("no Keycloak username, showing the form")
        self.send_response(302)
        self.send_header("Location", location)
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format, *args):
        sys.stderr.write(format % args + "\n")


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 6391), Handler).serve_forever()
