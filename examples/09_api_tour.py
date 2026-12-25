"""A walk through the real API: signup, login, refresh, theft, 2FA, organization, API key.

Start the product first:  docker compose --profile app up -d --build
"""

import re
import time

import httpx
import pyotp

SITE, MAIL = "http://localhost:8080", "http://localhost:8025"
email, password = f"tour-{int(time.time())}@example.com", "violet anchor teapot 7291"
api = httpx.Client(base_url=f"{SITE}/api", timeout=20)


def show(step: str, reply: httpx.Response) -> dict:
    body = reply.json() if reply.content and reply.content != b"null" else {}
    note = body.get("code") or body.get("status") or "" if isinstance(body, dict) else ""
    print(f"{step:<38}{reply.status_code} {note}".rstrip())
    return body


def link_token() -> str:
    for _ in range(20):
        found = httpx.get(f"{MAIL}/api/v1/search", params={"query": f'to:"{email}"'}).json()
        if found["messages"]:
            mail = httpx.get(f"{MAIL}/api/v1/message/{found['messages'][0]['ID']}").json()
            return re.search(r"#token=([\w-]+)", mail["Text"])[1]
        time.sleep(0.5)
    raise SystemExit("no email arrived")


person = {"email": email, "password": password}
show("sign up", api.post("/auth/signup", json={**person, "name": "Tour"}))
show("login before confirming", api.post("/auth/login", json=person))
confirm = {"token": link_token(), "password": password}
show("confirm email, signed in", api.post("/auth/verify-email", json=confirm))
login = show("login", api.post("/auth/login", json=person))
api.headers["Authorization"] = f"Bearer {login['access_token']}"
show("my profile", api.get("/me"))

old_cookie = api.cookies["refresh_token"]
show("refresh", api.post("/auth/refresh"))
print("   cookie was replaced:", api.cookies["refresh_token"] != old_cookie)

secret = show("start two-step setup", api.post("/me/totp/setup"))["secret"]
totp = pyotp.TOTP(secret)
show("turn it on", api.post("/me/totp/enable", json={"code": totp.now()}))
step1 = show("login again, step 1", api.post("/auth/login", json=person))
code = {"mfa_token": step1["mfa_token"], "code": totp.at(time.time() + 30)}
login = show("login again, step 2", api.post("/auth/mfa", json=code))
api.headers["Authorization"] = f"Bearer {login['access_token']}"  # the new session

org = show("create organization", api.post("/orgs", json={"name": "Tour Inc"}))["id"]
show("create project", api.post(f"/orgs/{org}/projects", json={"name": "Website"}))
new_key = {"name": "read only", "scopes": ["projects:read"]}
key = show("create API key", api.post(f"/orgs/{org}/api-keys", json=new_key))["secret"]

with httpx.Client(base_url=f"{SITE}/api", headers={"Authorization": f"Bearer {key}"}) as robot:
    show("key reads projects", robot.get(f"/orgs/{org}/projects"))
    show("key tries to write", robot.post(f"/orgs/{org}/projects", json={"name": "x"}))
    show("key tries the account", robot.get("/me"))

show("sign out", api.post("/auth/logout"))
show("profile after sign out", api.get("/me"))
