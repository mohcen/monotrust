import base64
import concurrent.futures
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import re
import secrets
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request

from browser import MAILS, Admin, Browser, last_mail, start_mail

base = sys.argv[1]
realm = "trust"
admin = Admin(base, realm, os.environ["KC_ADMIN"], os.environ["KC_ADMIN_PASSWORD"])
example = json.loads(pathlib.Path(__file__).parents[2].joinpath("examples/realm.json").read_text())
SEED = "monotrust-smoke-seed"
LEAKED = "leaked-" + secrets.token_hex(8)
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"


class Leaks(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        digest = hashlib.sha1(LEAKED.encode()).hexdigest().upper()
        down = self.path.endswith(hashlib.sha1(b"check-is-down").hexdigest().upper()[:5])
        self.send_response(503 if down else 200)
        self.end_headers()
        self.wfile.write((digest[5:] + ":7\r\n" if self.path.endswith("/" + digest[:5]) else "0" * 35 + ":0\r\n").encode())

    def log_message(self, *args):
        pass


def code():
    digest = hmac.new(SEED.encode(), struct.pack(">Q", int(time.time()) // 30), "sha1").digest()
    start = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[start:start + 4])[0] & 0x7fffffff) % 1000000:06d}"


class Person:
    def __init__(self, name, second=True, api=admin):
        self.mail, self.password, self.api = f"{name}-{secrets.token_hex(3)}@example.org", secrets.token_urlsafe(16), api
        credentials = [dict(type="password", value=self.password)]
        if second:
            credentials.append(dict(type="otp", secretData=json.dumps(dict(value=SEED)),
                                    credentialData=json.dumps(dict(subType="totp", digits=6, period=30, algorithm="HmacSHA1"))))
        api.call("POST", "/users", dict(username=self.mail, email=self.mail, emailVerified=True, enabled=True,
                                        firstName="Test", lastName="User", credentials=credentials))
        self.id = api.user(self.mail)["id"]

    def devices(self):
        return [c for c in self.api.call("GET", f"/users/{self.id}/credentials") if c["type"] == "trusted-device"]

    def details(self, kind="LOGIN"):
        for _ in range(30):
            events = self.api.call("GET", f"/events?type={kind}&user={self.id}")
            if events:
                return events[0].get("details", {})
            time.sleep(0.1)
        raise AssertionError("no event")


class Computer(Browser):
    def __init__(self, agent=FIREFOX, ip="198.51.100.7", country="AT", name=realm):
        super().__init__(base, name)
        self.jar = next(h.cookiejar for h in self.opener.handlers if hasattr(h, "cookiejar"))
        self.opener.addheaders = [("User-Agent", agent), ("X-Forwarded-For", ip), ("X-Country", country)]

    def leave(self):
        for cookie in list(self.jar):
            if not cookie.name.startswith("MONOTRUST_"):
                self.jar.clear(cookie.domain, cookie.path, cookie.name)
        return self

    def password(self, person, client="shop", **extra):
        return self.leave().start(client, "auth", **extra).send(username=person.mail, password=person.password)

    def asked(self):
        assert 'name="otp"' in self.page, "no second step: " + re.sub(r"\s+", " ", re.sub("<[^>]+>", " ", self.page))[-300:] + self.location
        return self

    def second(self):
        return self.asked().send(otp=code())

    def trust(self, person, client="shop"):
        self.password(person, client).second().shows("Trust this browser?").send(trust="yes").done()
        return self

    def token(self, client):
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.location).query)
        data = dict(grant_type="authorization_code", client_id=client, code=query["code"][0], redirect_uri=f"http://localhost/{client}")
        return json.load(urllib.request.urlopen(f"{base}/realms/{self.realm}/protocol/openid-connect/token",
                                                urllib.parse.urlencode(data).encode()))["access_token"]


def claims(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def mails(person):
    return [m for m in MAILS if m["to"] == person.mail]


def trusted_browser_skips():
    person, here = Person("skip"), Computer()
    here.trust(person)
    here.password(person).done()
    details = person.details()
    assert (details["monotrust_device"], details["monotrust_trusted"]) == ("known", "true"), details
    told = [e["details"] for e in admin.call("GET", f"/events?type=UPDATE_CREDENTIAL&user={person.id}")]
    assert all(e["credential_type"] == "trusted-device" for e in told), told
    assert [(e.get("monotrust_device"), e.get("monotrust_trusted")) for e in told] == [(None, "true"), ("first", None)], told
    device, = person.devices()
    assert device["userLabel"] == "Firefox / Linux" and "hash" not in json.dumps(device), device
    cookie = next(c for c in here.jar if c.name.startswith("MONOTRUST_"))
    assert cookie.path == f"/realms/{realm}/" and cookie.has_nonstandard_attr("HttpOnly") and not cookie.secure
    Computer().password(person).asked()


def apps_differ():
    person, here = Person("apps"), Computer()
    here.trust(person)
    here.password(person, "intranet").done()
    here.password(person, "kiosk").second().done()
    here.password(person).done()


def shared_browser():
    one, two, here = Person("one"), Person("two"), Computer()
    here.trust(one)
    here.password(two).second().shows("Trust this browser?").send(trust="no").done()
    here.password(two).second().done()
    here.password(one).done()
    assert not mails(two)


def stolen_or_broken_cookie():
    one, two, here = Person("mine"), Person("theirs"), Computer()
    here.trust(one).trust(two)
    cookies = [c for c in here.jar if c.name.startswith("MONOTRUST_")]
    assert len(cookies) == 2
    cookies[0].value, cookies[1].value = cookies[1].value, cookies[0].value
    here.password(one).asked()
    here.password(two).asked()
    for cookie in [c for c in here.jar if c.name.startswith("MONOTRUST_")]:
        cookie.value = cookie.value.split(".")[0] + "." + "0" * 64
    here.password(one).asked()


def password_change_ends_trust():
    person, here = Person("reset"), Computer()
    here.trust(person)
    person.password = secrets.token_urlsafe(16)
    admin.call("PUT", f"/users/{person.id}/reset-password", dict(type="password", value=person.password))
    here.password(person).second().shows("Trust this browser?").send(trust="yes").done()
    here.password(person).done()
    new = secrets.token_urlsafe(16)
    here.start("shop", "auth", kc_action="UPDATE_PASSWORD")
    if 'name="otp"' in here.page:
        here.second()
    here.send(**{"password-new": new, "password-confirm": new}).done()
    person.password = new
    here.password(person).asked()


def admin_signs_out():
    person, here = Person("out"), Computer()
    here.trust(person)
    admin.call("POST", f"/users/{person.id}/logout")
    here.password(person).asked()


def second_factor_removed():
    for remove in ("admin", "user"):
        person, here = Person("lost"), Computer()
        here.trust(person)
        otp, = [c for c in person.api.call("GET", f"/users/{person.id}/credentials") if c["type"] == "otp"]
        assert json.loads(person.devices()[0]["credentialData"])["trustedUntil"] > 0
        if remove == "admin":
            admin.call("DELETE", f"/users/{person.id}/credentials/{otp['id']}")
        else:
            here.start("shop", "auth", kc_action="delete_credential:" + otp["id"])
            if 'name="otp"' in here.page:
                here.second()
            here.send(accept="on").done()
        assert json.loads(person.devices()[0]["credentialData"])["trustedUntil"] == 0, remove


def admin_removes_browser():
    person, here, there = Person("one-less"), Computer(), Computer(CHROME)
    here.trust(person)
    there.trust(person)
    device, = [d for d in person.devices() if d["userLabel"].startswith("Chrome")]
    admin.call("DELETE", f"/users/{person.id}/credentials/{device['id']}")
    there.password(person).asked()
    here.password(person).done()


def actions_without_second_factor():
    person, here = Person("simple", second=False), Computer()
    here.password(person).done()
    here.start("shop", "auth", kc_action="CONFIGURE_TOTP")
    assert 'name="totpSecret"' in here.page, re.sub("<[^>]+>", " ", here.page)[-300:]
    here.password(person).done()
    here.start("shop", "auth", kc_action="delete_credential:" + person.devices()[0]["id"])
    assert 'name="accept"' in here.page, re.sub("<[^>]+>", " ", here.page)[-300:]
    here.send(accept="on").done()
    assert not person.devices()


def user_removes_browser():
    person, here = Person("remove"), Computer()
    here.trust(person)
    request = urllib.request.Request(f"{base}/realms/{realm}/account/credentials", headers={
        "Authorization": "Bearer " + here.token("shop"), "Accept": "application/json"})
    listed = [c for c in json.load(urllib.request.urlopen(request)) if c["type"] == "trusted-device"]
    assert listed and listed[0]["removeable"] and len(listed[0]["userCredentialMetadatas"]) == 1, listed
    device, = person.devices()
    here.start("shop", "auth", kc_action="delete_credential:" + device["id"])
    if 'name="otp"' in here.page:
        here.second()
    here.send(accept="on").done()
    assert not [d for d in person.devices() if d["id"] == device["id"]]
    here.password(person).asked()


def without_second_factor():
    person, here = Person("plain", second=False), Computer()
    here.password(person).done()
    here.password(person).done()
    assert person.details()["monotrust_trusted"] == "false" and len(person.devices()) == 1
    here.start("shop", "auth", kc_action="UPDATE_PASSWORD")
    assert 'name="password-new"' in here.page, re.sub("<[^>]+>", " ", here.page)[-300:]


def strict_app():
    person, here = Person("strict"), Computer()
    here.trust(person)
    here.password(person).done()
    assert claims(here.token("shop"))["acr"] == "password"
    here.start("bank", "auth").second().done()
    assert claims(here.token("bank"))["acr"] == "strong"
    here.password(person, "bank").second().done()


def new_browser_mail():
    person = Person("mail")
    Computer().trust(person)
    Computer(CHROME, "192.0.2.44").password(person).second().shows("Trust this browser?")
    subject, text, page = last_mail(person.mail)
    assert subject == "New sign-in to Example", subject
    for part in ("Chrome / Windows", "192.0.2.44", "shop", "UTC", f"/realms/{realm}/account/account-security/signing-in"):
        assert part in text and part in page, (part, text)
    assert len(mails(person)) == 1


def failed_logins():
    person, here = Person("wrong"), Computer()
    here.trust(person)
    here.leave().start("shop", "auth")
    for _ in range(3):
        here.send(username=person.mail, password="nope").shows("Invalid username or password")
        time.sleep(0.4)
    here.send(username=person.mail, password=person.password).second().done()
    assert "failed-logins" in person.details()["monotrust_signals"]


def other_country():
    person, here = Person("travel"), Computer()
    here.trust(person)
    here.opener.addheaders[2] = ("X-Country", "DE")
    here.password(person).second().done()
    here.password(person).done()


def listed_network():
    person = Person("listed", second=False)
    page = Computer(ip="203.0.113.9").password(person)
    assert "code=" not in page.location and not person.devices()


def action_in_between():
    person, here = Person("between"), Computer()
    admin.call("PUT", f"/users/{person.id}", dict(requiredActions=["UPDATE_PROFILE"]))
    here.password(person).second().shows("Trust this browser?").send(trust="yes")
    here.send(email=person.mail, firstName="Test", lastName="User").done()
    assert any(e["details"].get("monotrust_device") == "first" for e in admin.call("GET", f"/events?type=UPDATE_CREDENTIAL&user={person.id}"))
    here.password(person).done()


def many_browsers():
    person, here = Person("many"), Computer()
    here.trust(person)
    for number in range(11):
        Computer(ip=f"192.0.2.{number}").password(person).second().shows("Trust this browser?")
    names = {d["userLabel"] for d in person.devices()}
    assert len(names) == 10 and {"Firefox / Linux", "Firefox / Linux (2)"} & names, names
    here.password(person).done()


def reload_page():
    person, here = Person("reload"), Computer()
    here.password(person).second().shows("Trust this browser?")
    here.open(json.loads(re.search(r'replaceState\(\{\}, "some title", ("[^"]+")', here.page).group(1))).shows("Trust this browser?").send(trust="maybe").shows("Trust this browser?").send(trust="yes").done()
    assert len(person.devices()) == 1


def leaked_password():
    person = Person("leak", second=False)
    for value, wanted in ((LEAKED, False), ("check-is-down", True), (secrets.token_urlsafe(16), True)):
        try:
            admin.call("PUT", f"/users/{person.id}/reset-password", dict(type="password", value=value))
            done = True
        except AssertionError as e:
            done = False
            print("admin api says:", str(e)[-160:])
        assert done == wanted, value == LEAKED
    page = Computer().start("shop", "registrations").send(username="x" + secrets.token_hex(4), email=f"{secrets.token_hex(4)}@example.org",
                                                          firstName="A", lastName="B", password=LEAKED, password_confirm=LEAKED)
    page.shows("This password appeared in a data leak")


def mail_down():
    other = dict(json.loads(json.dumps(example)), realm="trust-" + secrets.token_hex(3))
    other["smtpServer"]["port"] = "9"
    admin.create_realm(other)
    api = Admin(base, other["realm"], admin.login["username"], admin.login["password"])
    api.call("PUT", "", dict(api.call("GET", ""), otpPolicyCodeReusable=True))
    try:
        person = Person("down", api=api)
        Computer(name=other["realm"]).trust(person)
        start = time.time()
        Computer(CHROME, name=other["realm"]).password(person).second().shows("Trust this browser?").send(trust="yes").done()
        assert time.time() - start < 8
    finally:
        api.delete_realm(other["realm"])


TESTS = [trusted_browser_skips, apps_differ, shared_browser, stolen_or_broken_cookie, password_change_ends_trust,
         admin_signs_out, second_factor_removed, admin_removes_browser, actions_without_second_factor, user_removes_browser, without_second_factor, strict_app, new_browser_mail, failed_logins, other_country,
         listed_network, action_in_between, many_browsers, reload_page, leaked_password, mail_down]

if __name__ == "__main__":
    start_mail()
    threading.Thread(target=http.server.ThreadingHTTPServer(("0.0.0.0", 8027), Leaks).serve_forever, daemon=True).start()
    admin.call("PUT", "", dict(admin.call("GET", ""), eventsEnabled=True, otpPolicyCodeReusable=True))
    wanted = [test for test in TESTS if len(sys.argv) < 3 or test.__name__ in sys.argv[2:]]
    failed = []
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for test, run in [(test, pool.submit(test)) for test in wanted]:
            try:
                run.result()
            except Exception as e:
                failed.append(test.__name__)
                print("FAILED", test.__name__, type(e).__name__, str(e)[-900:])
    print(f"{len(wanted) - len(failed)} of {len(wanted)} ok")
    sys.exit(bool(failed))
