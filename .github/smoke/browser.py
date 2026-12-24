import copy
import email
import email.policy
import html
import json
import re
import secrets
import socketserver
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar, DefaultCookiePolicy

MAILS = []


class Smtp(socketserver.StreamRequestHandler):
    def handle(self):
        def say(text):
            self.wfile.write((text + "\r\n").encode())

        say("220 test")
        while line := self.rfile.readline():
            command = line.strip().upper()
            if command == b"DATA":
                say("354 go")
                body = b""
                while (line := self.rfile.readline()) != b".\r\n":
                    body += line
                MAILS.append(email.message_from_bytes(body, policy=email.policy.default))
                say("250 ok")
            elif command == b"QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


class SmtpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_mail(port=8026):
    server = SmtpServer(("0.0.0.0", port), Smtp)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def last_mail(address):
    for _ in range(40):
        for mail in reversed(MAILS):
            if mail["to"] == address:
                parts = [mail.get_body((kind,)).get_content().replace("\r\n", "\n") for kind in ("plain", "html")]
                return mail["subject"], *parts
        time.sleep(0.1)
    raise AssertionError(f"no mail for {address}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None if newurl.startswith("http://localhost/") else super().redirect_request(req, fp, code, msg, headers, newurl)


class Browser:
    def __init__(self, base, realm):
        self.base, self.realm = base, realm
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(
            CookieJar(DefaultCookiePolicy(secure_protocols=("http", "https")))), NoRedirect)
        self.page, self.status, self.location, self.url = "", 0, "", ""

    def tab(self):
        return copy.copy(self)

    def open(self, url, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        try:
            response = self.opener.open(urllib.request.Request(url, body), timeout=30)
        except urllib.error.HTTPError as e:
            response = e
        self.page = response.read().decode()
        self.status, self.location, self.url = response.status, response.headers.get("Location", ""), response.url
        return self

    def start(self, client, endpoint="registrations", **extra):
        query = dict(client_id=client, response_type="code", scope="openid", redirect_uri=f"http://localhost/{client}",
                     nonce=secrets.token_hex(4), **extra)
        return self.open(f"{self.base}/realms/{self.realm}/protocol/openid-connect/{endpoint}?" + urllib.parse.urlencode(query))

    def send(self, **fields):
        action = html.unescape(re.search(r'<form[^>]*action="([^"]+)"', self.page).group(1))
        return self.open(urllib.parse.urljoin(self.url, action), {k.replace("_", "-") if k == "password_confirm" else k: v for k, v in fields.items()})

    def shows(self, text):
        plain = html.unescape(self.page)
        assert text in plain, f"'{text}' not on page ({self.status}, {self.url[:90]}): " + re.sub(r"\s+", " ", re.sub(r"<script.*?</script>|<[^>]+>", " ", plain, flags=re.S))[-600:]
        return self

    def done(self):
        assert "code=" in self.location, f"no login: {self.status} " + re.sub(r"\s+", " ", re.sub(r"<script.*?</script>|<[^>]+>", " ", self.page, flags=re.S))[-600:]
        return self


class Admin:
    def __init__(self, base, realm, user, password):
        self.base, self.realm = base, realm
        self.login = dict(grant_type="password", client_id="admin-cli", username=user, password=password)

    def call(self, method, path, body=None, whole=False):
        token = json.load(urllib.request.urlopen(f"{self.base}/realms/master/protocol/openid-connect/token",
                                                 urllib.parse.urlencode(self.login).encode()))["access_token"]
        root = f"{self.base}/admin/realms"
        request = urllib.request.Request(root + (path if whole else f"/{self.realm}{path}"), method=method,
                                         data=None if body is None else json.dumps(body).encode(),
                                         headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"})
        try:
            data = urllib.request.urlopen(request).read()
        except urllib.error.HTTPError as e:
            raise AssertionError(f"{method} {path}: {e.code} {e.read().decode()[:300]}")
        return json.loads(data) if data else None

    def create_realm(self, realm):
        self.call("POST", "", realm, whole=True)

    def delete_realm(self, name):
        self.call("DELETE", f"/{name}", whole=True)

    def user(self, address):
        found = self.call("GET", "/users?exact=true&email=" + urllib.parse.quote(address))
        if not found:
            return None
        user = found[0]
        user["groups"] = [g["path"] for g in self.call("GET", f"/users/{user['id']}/groups")]
        user["roles"] = [r["name"] for r in self.call("GET", f"/users/{user['id']}/role-mappings/realm")]
        return user
