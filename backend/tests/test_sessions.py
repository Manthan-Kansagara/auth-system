from concurrent.futures import ThreadPoolExecutor

from app.services import session_service
from tests.authenticator import Authenticator
from tests.conftest import PASSWORD, Browser, no_recent_login, sql
from tests.test_mfa_passkeys import add_passkey, passkey_login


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


def test_theft_inside_the_grace_period_is_found_later(person, mail):
    """Both used the same token within seconds, so both hold a valid new one."""
    ann = person("ann@example.com")
    stolen = cookie(ann)
    ann.post("/auth/refresh", expect=200)
    thief = refresh_with(mail, stolen).cookies["refresh_token"]
    after_grace()
    ann.post("/auth/refresh", expect=200)
    after_grace()
    assert refresh_with(mail, thief).status_code == 401
    ann.get("/me", 401)
    assert "We signed out one of your devices" in mail.subjects("ann@example.com")


def test_a_lost_answer_does_not_look_like_theft(person, mail):
    """The server rotated the token, but the connection broke before the cookie arrived."""
    ann = person("ann@example.com")
    before = cookie(ann)
    ann.post("/auth/refresh", expect=200)
    ann.http.cookies.clear()
    again = refresh_with(mail, before)
    after_grace()
    assert refresh_with(mail, again.cookies["refresh_token"]).status_code == 200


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


def test_signing_in_again_replaces_the_session_of_this_browser(person):
    ann = person("ann@example.com")
    ann.login("ann@example.com")
    assert len(ann.get("/me/sessions", 200).json()) == 1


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


def test_email_taken_while_the_link_was_open(person, mail):
    ann = person("ann@example.com")
    ann.post("/me/email", {"email": "new@example.com"}, 202)
    token = mail.token("new@example.com")
    person("new@example.com")
    reply = ann.post("/auth/confirm-email-change", {"token": token}, 409)
    assert reply.json()["code"] == "email_taken"


def test_email_changes_do_not_block_a_password_reset(person):
    ann = person("ann@example.com")
    for number in range(5):
        ann.post("/me/email", {"email": f"thief{number}@example.com"}, 202)
    ann.post("/me/email", {"email": "thief9@example.com"}, 429)
    ann.post("/auth/forgot-password", {"email": "ann@example.com"}, 202)


def test_change_to_a_used_email_looks_like_any_other(person, mail):
    ann = person("ann@example.com")
    person("bob@example.com")

    def visible(email):
        """Everything that the person who asks can see."""
        ann.post("/me/email", {"email": email}, 202)
        event = ann.get("/me/activity", 200).json()[0]
        return event["action"], event["detail"], mail.subjects("ann@example.com")[-1]

    assert visible("bob@example.com") == visible("free@example.com")
    assert mail.subjects("bob@example.com")[-1] == "Someone tried to use your email address"


def test_reset_removes_what_an_intruder_may_have_added(person, mail):
    ann, device = person("ann@example.com"), Authenticator()
    add_passkey(ann, device)
    org = ann.post("/orgs", {"name": "Acme"}, 201).json()["id"]
    body = {"name": "x", "scopes": ["projects:read"]}
    key = ann.post(f"/orgs/{org}/api-keys", body, 201).json()["secret"]
    ann.post("/auth/forgot-password", {"email": "ann@example.com"}, 202)
    body = {"token": mail.token("ann@example.com"), "password": "a brand new password"}
    ann.post("/auth/reset-password", body, 204)
    passkey_login(Browser(mail), device, expect=400)
    robot = Browser(mail)
    robot.use(key)
    robot.get("/whoami", 401)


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
