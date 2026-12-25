import json
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.services import oauth_service
from scripts import demo_idp
from tests.conftest import Browser, sql

CALLBACK = "http://localhost:5173/api/auth/oauth/demo/callback"


@pytest.fixture(autouse=True)
def provider(monkeypatch):
    """Send the API's calls to the demo provider running in this process."""
    idp = TestClient(demo_idp.app, base_url="http://idp.test", follow_redirects=False)
    monkeypatch.setattr(demo_idp, "ISSUER", "http://idp.test")
    monkeypatch.setattr(oauth_service.httpx, "post", lambda url, **kw: idp.post(url, **without(kw)))

    class Keys:
        def get_signing_key_from_jwt(self, token):
            key = idp.get("/jwks").json()["keys"][0]
            return jwt.PyJWK(key)

    monkeypatch.setattr(oauth_service, "_signing_keys", lambda url: Keys())
    return idp


def without(kwargs):
    return {k: v for k, v in kwargs.items() if k != "timeout"}


def approve(idp, url: str, email: str) -> str:
    """The person clicks Allow. Returns the path the browser is sent back to."""
    query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert query["code_challenge_method"] == "S256" and query["redirect_uri"] == CALLBACK
    form = {k: query[k] for k in ("redirect_uri", "state", "code_challenge", "nonce")}
    back = idp.post("/approve", data={**form, "email": email, "name": "Demo"}).headers["location"]
    return back.removeprefix("http://localhost:5173/api")


def social_login(browser, idp, email: str) -> str:
    url = browser.get("/auth/oauth/demo/start", 302).headers["location"]
    return browser.get(approve(idp, url, email), 303).headers["location"]


def signed_in_as(browser) -> str:
    browser.use(browser.post("/auth/refresh", expect=200).json()["access_token"])
    return browser.get("/me", 200).json()["email"]


def test_first_login_creates_an_account(browser, provider):
    assert social_login(browser, provider, "ann@example.com") == "http://localhost:5173"
    assert signed_in_as(browser) == "ann@example.com"
    assert browser.get("/me").json()["has_password"] is False
    social_login(browser, provider, "ann@example.com")
    assert sql("SELECT count(*) FROM users") == [(1,)]


def test_same_verified_email_joins_the_existing_account(person, mail, provider):
    ann, fresh = person("ann@example.com"), Browser(mail)
    social_login(fresh, provider, "ann@example.com")
    assert signed_in_as(fresh) == "ann@example.com" and fresh.id == ann.id


def test_social_login_does_not_skip_the_second_step(person, mail, provider):
    ann, fresh = person("ann@example.com"), Browser(mail)
    ann.enable_totp()
    location = social_login(fresh, provider, "ann@example.com")
    assert "/login/verify#token=" in location
    fresh.post("/auth/refresh", expect=401)
    token = location.split("token=")[1]
    fresh.post("/auth/mfa", {"mfa_token": token, "code": ann.code()}, 200)


def test_callback_needs_the_same_browser_and_works_once(browser, mail, provider):
    """Login CSRF: the attacker sends the victim a callback link of the attacker's account."""
    url = browser.get("/auth/oauth/demo/start", 302).headers["location"]
    path = approve(provider, url, "attacker@example.com")
    victim = Browser(mail)
    assert victim.get(path, 303).headers["location"].endswith("error=oauth_failed")
    # That attempt also used up the state.
    assert browser.get(path, 303).headers["location"].endswith("error=oauth_failed")
    assert sql("SELECT * FROM users") == []


def failed(browser, provider) -> bool:
    return social_login(browser, provider, "ann@example.com").endswith("error=oauth_failed")


def test_id_token_is_checked(browser, provider, monkeypatch):
    real = oauth_service._oidc_profile
    monkeypatch.setattr(oauth_service, "_oidc_profile", lambda p, t, n: real(p, t, "other nonce"))
    assert failed(browser, provider)
    monkeypatch.setattr(oauth_service, "_oidc_profile", real)
    monkeypatch.setattr(demo_idp, "ISSUER", "https://evil.example")
    assert failed(browser, provider)
    monkeypatch.setattr(demo_idp, "ISSUER", "http://idp.test")
    keys = json.dumps(provider.get("/jwks").json())
    monkeypatch.setattr(demo_idp, "KEY", rsa.generate_private_key(65537, 2048))
    old = jwt.PyJWK(json.loads(keys)["keys"][0])
    fixed = type("Keys", (), {"get_signing_key_from_jwt": lambda self, token: old})()
    monkeypatch.setattr(oauth_service, "_signing_keys", lambda url: fixed)
    assert failed(browser, provider)


def test_unverified_provider_email_is_refused(person, mail, provider, monkeypatch):
    person("ann@example.com")
    real = demo_idp.jwt.encode
    monkeypatch.setattr(
        demo_idp.jwt, "encode", lambda c, *a, **k: real({**c, "email_verified": False}, *a, **k)
    )
    location = social_login(Browser(mail), provider, "ann@example.com")
    assert location.endswith("error=email_not_verified")


def test_link_and_unlink(person, provider):
    ann, bob = person("ann@example.com"), person("bob@example.com")
    url = ann.post("/auth/oauth/demo/link", expect=200).json()["url"]
    path = approve(provider, url, "ann.private@example.com")
    assert ann.get(path, 303).headers["location"].endswith("/settings/security")
    url = bob.post("/auth/oauth/demo/link", expect=200).json()["url"]
    path = approve(provider, url, "ann.private@example.com")
    location = bob.get(path, 303).headers["location"]
    assert location.endswith("/settings/security?error=identity_in_use")
    [identity] = ann.get("/me/security", 200).json()["identities"]
    bob.call("DELETE", f"/me/identities/{identity['id']}", expect=404)
    ann.call("DELETE", f"/me/identities/{identity['id']}", expect=204)


def test_a_link_cannot_be_finished_after_the_session_ended(person, provider, mail):
    """An intruder starts linking, the owner resets the password, the intruder continues."""
    intruder = person("ann@example.com")
    url = intruder.post("/auth/oauth/demo/link", expect=200).json()["url"]
    path = approve(provider, url, "intruder@example.com")
    intruder.post("/auth/forgot-password", {"email": "ann@example.com"}, 202)
    body = {"token": mail.token("ann@example.com"), "password": "a brand new password"}
    intruder.post("/auth/reset-password", body, 204)
    assert intruder.get(path, 303).headers["location"].endswith("error=session_ended")
    assert sql("SELECT * FROM identities") == []


def test_github_uses_only_the_verified_primary_email(monkeypatch):
    emails = [
        {"email": "Other@example.com", "primary": False, "verified": True},
        {"email": "Ann@example.com", "primary": True, "verified": True},
    ]

    def api(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer gh-token"
        body = {"id": 7, "login": "ann", "name": None} if request.url.path == "/user" else emails
        return httpx.Response(200, json=body)

    client = httpx.Client
    monkeypatch.setattr(
        oauth_service.httpx,
        "Client",
        lambda **kw: client(transport=httpx.MockTransport(api), **without(kw)),
    )
    profile = oauth_service._github_profile("gh-token")
    assert (profile.subject, profile.email, profile.name) == ("7", "ann@example.com", "ann")
    emails[1]["verified"] = False
    with pytest.raises(oauth_service.AppError, match="not verified"):
        oauth_service._github_profile("gh-token")


def test_unknown_provider(browser):
    browser.get("/auth/oauth/google/start", 404)  # not configured
    names = [p["name"] for p in browser.get("/auth/oauth/providers", 200).json()]
    assert names == ["github", "demo"]
