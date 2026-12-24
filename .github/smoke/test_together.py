import json
import pathlib
import re
import time

import test_trust
from browser import MAILS, Admin, last_mail, start_mail
from test_trust import CHROME, Computer, Person, base, example

NAME = "together"
api = Admin(base, NAME, test_trust.admin.login["username"], test_trust.admin.login["password"])

MONOTIFY = any(p["id"] == "monotify-otp" for p in test_trust.admin.call("GET", "/authentication/authenticator-providers"))


def together():
    realm = json.loads(json.dumps(example))
    realm.update(realm=NAME, loginTheme="monotheme", emailTheme="monotheme", eventsEnabled=True,
                 roles=dict(realm=[dict(name="banker")]))
    for flow in realm["authenticationFlows"]:
        for step in flow["authenticationExecutions"]:
            if MONOTIFY and step.get("authenticator") == "auth-otp-form":
                step.update(authenticator="monotify-otp", authenticatorConfig="codes")
    outer = next(f for f in realm["authenticationFlows"] if f["alias"] == "sign-in")
    login = dict(outer, alias="sign-in login", topLevel=False)
    step = dict(authenticatorFlow=False, requirement="REQUIRED", userSetupAllowed=False)
    outer["authenticationExecutions"] = [
        dict(step, authenticatorFlow=True, flowAlias="sign-in login", priority=10),
        dict(step, authenticator="monogate-access", authenticatorConfig="access", priority=20)]
    realm["authenticationFlows"].append(login)
    realm["authenticatorConfig"] += [
        dict(alias="codes", config=dict(channels="email")),
        dict(alias="access", config=dict(allow="not client == bank or role(banker)"))]
    return realm


def code(person, seen):
    if not MONOTIFY:
        return test_trust.code()
    for _ in range(60):
        found = [m for m in MAILS if m["to"] == person.mail and "New sign-in" not in m["subject"]]
        if len(found) > seen:
            return re.search(r"\b\d{6}\b", found[-1].get_body(("plain",)).get_content()).group()
        time.sleep(0.1)
    raise AssertionError("no code")


def main():
    person, here, there = Person("both", second=not MONOTIFY, api=api), Computer(name=NAME), Computer(CHROME, "192.0.2.80", name=NAME)
    here.password(person).asked()
    here.send(otp=code(person, 0)).shows("Trust this browser?")
    assert "monotheme" in here.page and "monotrust-text" in here.page
    here.send(trust="yes").done()
    here.password(person).done()
    there.password(person).send(otp=code(person, 1)).shows("Trust this browser?").send(trust="no").done()
    for _ in range(60):
        subject, _, page = last_mail(person.mail)
        if subject == "New sign-in to Example":
            break
        time.sleep(0.1)
    assert subject == "New sign-in to Example", subject
    assert "border-radius" in page and "Chrome / Windows" in page
    for _ in range(100):
        note = api.user(person.mail).get("attributes", {}).get("last_new_browser")
        if note:
            break
        time.sleep(0.2)
    assert note and note[0].startswith("Chrome / Windows from "), note
    here.password(person, "bank").send(otp=code(person, 2)).shows("Your account has no access to this application")
    api.call("POST", f"/users/{person.id}/role-mappings/realm", [api.call("GET", "/roles/banker")])
    here.password(person, "bank").send(otp=code(person, 3)).done()


if __name__ == "__main__":
    start_mail()
    api.create_realm(together())
    try:
        api.call("PUT", "", dict(api.call("GET", ""), otpPolicyCodeReusable=True))
        profile = api.call("GET", "/users/profile")
        api.call("PUT", "/users/profile", dict(profile, unmanagedAttributePolicy="ADMIN_VIEW"))
        for workflow in json.loads(pathlib.Path(__file__).parents[2].joinpath("examples/workflows.json").read_text()):
            api.call("POST", "/workflows", workflow)
        main()
        print("ok with monotify" if MONOTIFY else "ok without monotify")
    finally:
        api.delete_realm(NAME)
