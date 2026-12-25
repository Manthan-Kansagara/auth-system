from concurrent.futures import ThreadPoolExecutor

from app.services import session_service
from tests.conftest import PASSWORD, Browser, no_recent_login, sql


def cookie(browser: Browser) -> str:
    return browser.http.cookies["refresh_token"]


def refresh_with(mail, token: str):
    thief = Browser(mail)
    thief.http.cookies.set("refresh_token", token, domain="localhost.local", path="/api/auth")
    return thief.post("/auth/refresh")


def after_grace() -> None:
    sql("UPDATE refresh_tokens SET used_at = used_at - interval '1 minute'")


def test_cookie_flags(browser):
    browser.signup("ann@example.com")
    body = {"email": "ann@example.com", "password": PASSWORD}
    header = browser.post("/auth/login", body, 200).headers["set-cookie"]
    assert "HttpOnly" in header and "SameSite=strict" in header and "Path=/api/auth" in header
    assert "Max-Age" not in header  # a session cookie without "remember me"
    header = browser.post("/auth/login", {**body, "remember": True}, 200).headers["set-cookie"]
    assert "Max-Age=2592000" in header


def test_refresh_rotates_the_token(person):
    ann = person("ann@example.com")
    first = cookie(ann)
    ann.use(ann.post("/auth/refresh", expect=200).json()["access_token"])
    assert cookie(ann) != first
    ann.get("/me", 200)
    [(stored,)] = sql("SELECT count(*) FROM refresh_tokens WHERE token_hash = :t", t=first)
    assert stored == 0  # only hashes are stored


def test_a_stolen_refresh_token_ends_the_session(person, mail):
    ann = person("ann@example.com")
    stolen = cookie(ann)
    ann.post("/auth/refresh", expect=200)
    after_grace()
    assert refresh_with(mail, stolen).status_code == 401
    ann.get("/me", 401)  # the access token dies too
    ann.post("/auth/refresh", expect=401)
    assert "We signed out one of your devices" in mail.subjects("ann@example.com")


def test_two_tabs_can_refresh_together(person, mail):
    ann = person("ann@example.com")
    token = cookie(ann)
    with ThreadPoolExecutor(4) as pool:
        replies = list(pool.map(lambda _: refresh_with(mail, token), range(4)))
    assert [r.status_code for r in replies] == [200] * 4
    # Only one of them was given a new refresh token.
    assert sum("set-cookie" in r.headers for r in replies) == 1


def test_logout_works_at_once(person):
    ann = person("ann@example.com")
    ann.post("/auth/logout", expect=204)
    ann.get("/me", 401)
    ann.post("/auth/refresh", expect=401)


def test_session_and_idle_limits(person):
    ann = person("ann@example.com")
    sql("UPDATE refresh_tokens SET expires_at = now()")
    ann.post("/auth/refresh", expect=401)
    ann.get("/me", 200)
    sql("UPDATE sessions SET expires_at = now()")
    ann.get("/me", 401)


def test_list_and_end_sessions(person, mail):
    ann = person("ann@example.com")
    phone = Browser(mail, "Phone")
    phone.login("ann@example.com")
    assert "New sign-in to your account" in mail.subjects("ann@example.com")
    sessions = ann.get("/me/sessions", 200).json()
    other = next(s for s in sessions if not s["current"])
    assert other["user_agent"] == "Phone" and len(sessions) == 2
    bob = person("bob@example.com")
    bob.call("DELETE", f"/me/sessions/{other['id']}", expect=404)
    ann.call("DELETE", f"/me/sessions/{other['id']}", expect=204)
    phone.get("/me", 401)
    phone.login("ann@example.com")
    ann.post("/me/sessions/end-others", expect=204)
    phone.get("/me", 401)
    ann.get("/me", 200)


def test_change_password(person, mail):
    ann, phone = person("ann@example.com"), Browser(mail)
    phone.login("ann@example.com")
    new = "a brand new password"
    body = {"current_password": "wrong", "new_password": new}
    assert ann.post("/me/password", body, 400).json()["code"] == "wrong_password"
    ann.post("/me/password", {"current_password": PASSWORD, "new_password": new}, 204)
    ann.get("/me", 200)
    phone.get("/me", 401)
    phone.login("ann@example.com", new)


def test_sensitive_actions_need_a_recent_login(person):
    ann = person("ann@example.com")
    no_recent_login()
    for method, path, body in [
        ("DELETE", "/me", None),
        ("POST", "/me/email", {"email": "x@example.com"}),
        ("POST", "/me/totp/setup", None),
        ("POST", "/me/passkeys/options", None),
        ("POST", "/auth/oauth/demo/link", None),
    ]:
        assert ann.call(method, path, body, 403).json()["code"] == "reauth_required"
    ann.post("/me/prove", {"secret": "wrong"}, 400)
    ann.post("/me/prove", {"secret": PASSWORD}, 204)
    ann.post("/me/totp/setup", expect=200)


def test_change_email(person, mail):
    ann = person("ann@example.com")
    ann.post("/me/email", {"email": "new@example.com"}, 202)
    assert "Your email address is about to change" in mail.subjects("ann@example.com")
    ann.post("/auth/confirm-email-change", {"token": mail.token("new@example.com")}, 204)
    ann.login("new@example.com")


def test_password_reset_cancels_an_email_change(person, mail):
    """A thief with an open session starts a change. The owner's reset must stop it."""
    ann = person("ann@example.com")
    ann.post("/me/email", {"email": "thief@example.com"}, 202)
    ann.post("/auth/forgot-password", {"email": "ann@example.com"}, 202)
    body = {"token": mail.token("ann@example.com"), "password": "a brand new password"}
    ann.post("/auth/reset-password", body, 204)
    ann.post("/auth/confirm-email-change", {"token": mail.token("thief@example.com")}, 400)


def test_change_to_a_used_email_is_silent(person, mail):
    ann = person("ann@example.com")
    person("bob@example.com")
    before = len(mail.to("bob@example.com"))
    ann.post("/me/email", {"email": "bob@example.com"}, 202)
    assert len(mail.to("bob@example.com")) == before


def test_delete_account(person):
    ann = person("ann@example.com")
    ann.call("DELETE", "/me", expect=204)
    ann.get("/me", 401)
    assert sql("SELECT * FROM users") == []
    assert sql("SELECT 1 FROM audit_logs WHERE action = 'account.deleted'")


def test_redis_outage_closes_the_door(person, monkeypatch):
    import redis

    from app.core import store

    ann = person("ann@example.com")

    def down(**_):
        raise redis.ConnectionError

    monkeypatch.setattr(store, "_COUNT", down)
    ann.post("/auth/login", {"email": "ann@example.com", "password": PASSWORD}, 503)
    ann.get("/me", 200)  # people who are signed in can keep working


def test_grace_period_is_short():
    assert session_service.settings.refresh_grace_seconds <= 30
