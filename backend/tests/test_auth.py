import jwt
import pytest

from app.core import context as context_module
from app.core import security
from app.core.config import DEV_JWT_SECRET, Settings
from tests.conftest import PASSWORD, Browser, sql


def test_account_exists_only_after_the_email_is_confirmed(browser, mail):
    body = {"email": "Ann@Example.com", "name": "Ann", "password": PASSWORD}
    browser.post("/auth/signup", body, 202)
    assert sql("SELECT * FROM users") == []
    login = {"email": "ann@example.com", "password": PASSWORD}
    assert browser.post("/auth/login", login).status_code == 401
    link = {"token": mail.token("ann@example.com"), "password": PASSWORD}
    browser.use(browser.post("/auth/verify-email", link, 200).json()["access_token"])
    assert browser.get("/me", 200).json()["email"] == "ann@example.com"


def test_signup_reply_does_not_reveal_an_existing_account(browser, mail):
    browser.signup("ann@example.com")
    body = {"email": "ann@example.com", "name": "X", "password": "another good password"}
    old = browser.post("/auth/signup", body, 202)
    new = browser.post("/auth/signup", {**body, "email": "new@example.com"}, 202)
    assert old.content == new.content
    assert mail.subjects("ann@example.com")[-1] == "You already have an account"


def test_an_attacker_cannot_choose_the_password_of_a_new_account(mail):
    """Both sign up with the victim's address, and the victim opens the attacker's email."""
    victim, attacker = Browser(mail), Browser(mail)
    body = {"email": "victim@example.com", "name": "V"}
    victim.post("/auth/signup", {**body, "password": PASSWORD}, 202)
    own_link = mail.token("victim@example.com")
    attacker.post("/auth/signup", {**body, "password": "attacker password"}, 202)
    wrong_link = {"token": mail.token("victim@example.com"), "password": PASSWORD}
    reply = victim.post("/auth/verify-email", wrong_link, 400)
    assert reply.json()["code"] == "wrong_password"
    assert sql("SELECT * FROM users") == []
    victim.post("/auth/verify-email", {"token": own_link, "password": PASSWORD}, 200)
    victim.login("victim@example.com", PASSWORD)
    bad = {"email": "victim@example.com", "password": "attacker password"}
    attacker.post("/auth/login", bad, 401)


def test_email_links_work_once_and_expire(browser, mail):
    browser.signup("ann@example.com")
    used = {"token": mail.token("ann@example.com"), "password": PASSWORD}
    assert browser.post("/auth/verify-email", used, 400).json()["code"] == "bad_link"
    browser.post("/auth/magic-link", {"email": "ann@example.com"}, 202)
    sql("UPDATE one_time_tokens SET expires_at = now()")
    browser.post("/auth/magic-link/verify", {"token": mail.token("ann@example.com")}, 400)


def test_a_link_for_one_purpose_cannot_be_used_for_another(browser, mail):
    browser.signup("ann@example.com")
    browser.post("/auth/magic-link", {"email": "ann@example.com"}, 202)
    body = {"token": mail.token("ann@example.com"), "password": "a brand new password"}
    browser.post("/auth/reset-password", body, 400)


@pytest.mark.parametrize("password", ["short", "annabella-12345"])
def test_weak_passwords_are_refused(browser, password):
    body = {"email": "annabella@example.com", "name": "Ann", "password": password}
    assert browser.post("/auth/signup", body, 422).json()["code"] == "weak_password"


def test_breached_password_check_sends_only_a_prefix(monkeypatch):
    sent = []

    class Reply:
        # SHA-1("password") = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
        text = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9999\r\n0000000000000000000000000000000000A:0"

        def raise_for_status(self):
            return self

    monkeypatch.setattr(security.httpx, "get", lambda url, **_: sent.append(url) or Reply())
    assert security.is_breached("password") is True
    assert security.is_breached("something else") is False
    assert sent[0].endswith("/range/5BAA6")


def test_validation_errors_do_not_repeat_the_password(browser):
    reply = browser.post("/auth/login", {"email": "not-an-email", "password": "my-secret"}, 422)
    assert "my-secret" not in reply.text


def test_names_cannot_carry_links(browser):
    body = {"email": "a@example.com", "name": "Win at https://evil.example", "password": PASSWORD}
    browser.post("/auth/signup", body, 422)


def test_unknown_email_and_wrong_password_look_the_same(browser):
    browser.signup("ann@example.com")
    wrong = browser.post("/auth/login", {"email": "ann@example.com", "password": "nope"}, 401)
    unknown = browser.post("/auth/login", {"email": "bob@example.com", "password": "nope"}, 401)
    assert wrong.json() == unknown.json()


def test_password_guessing_is_stopped(browser):
    browser.signup("ann@example.com")
    for _ in range(5):
        browser.post("/auth/login", {"email": "ann@example.com", "password": "nope"}, 401)
    reply = browser.post("/auth/login", {"email": "ann@example.com", "password": PASSWORD}, 429)
    assert int(reply.headers["retry-after"]) > 0


def test_correct_login_resets_the_counter(browser):
    browser.signup("ann@example.com")
    for _ in range(3):
        for _ in range(4):
            browser.post("/auth/login", {"email": "ann@example.com", "password": "nope"}, 401)
        browser.login("ann@example.com")


def test_password_is_stored_as_argon2id(browser):
    browser.signup("ann@example.com")
    [(stored,)] = sql("SELECT password_hash FROM users")
    assert stored.startswith("$argon2id$")


def test_access_token_must_be_ours(browser, person):
    ann = person("ann@example.com")
    claims = jwt.decode(ann.http.headers["authorization"][7:], options={"verify_signature": False})
    forged = [
        jwt.encode(claims, "x" * 40, algorithm="HS256"),
        jwt.encode(claims, "", algorithm="none"),
        jwt.encode({**claims, "exp": 1}, DEV_JWT_SECRET, algorithm="HS256"),
        jwt.encode({**claims, "aud": "other"}, DEV_JWT_SECRET, algorithm="HS256"),
        "rubbish",
    ]
    for token in forged:
        browser.use(token)
        browser.get("/me", 401)
    browser.use(jwt.encode(claims, DEV_JWT_SECRET, algorithm="HS256"))
    browser.get("/me", 200)  # the same claims with our key do work


def test_magic_link(browser, mail):
    browser.signup("ann@example.com")
    browser.post("/auth/magic-link", {"email": "nobody@example.com"}, 202)
    assert mail.to("nobody@example.com") == []
    browser.post("/auth/magic-link", {"email": "ann@example.com"}, 202)
    link = {"token": mail.token("ann@example.com")}
    browser.use(browser.post("/auth/magic-link/verify", link, 200).json()["access_token"])
    browser.get("/me", 200)
    browser.post("/auth/magic-link/verify", link, 400)


def test_password_reset_signs_out_every_device(person, mail):
    ann, laptop = person("ann@example.com"), Browser(mail)
    laptop.login("ann@example.com")
    ann.post("/auth/forgot-password", {"email": "ann@example.com"}, 202)
    token = mail.token("ann@example.com")
    ann.post("/auth/reset-password", {"token": token, "password": "short"}, 422)
    # The weak attempt did not waste the link.
    ann.post("/auth/reset-password", {"token": token, "password": "a brand new password"}, 204)
    for device in (ann, laptop):
        device.get("/me", 401)
        device.post("/auth/refresh", expect=401)
    ann.post("/auth/login", {"email": "ann@example.com", "password": PASSWORD}, 401)
    ann.login("ann@example.com", "a brand new password")


def test_other_sites_are_refused(browser):
    reply = browser.http.post("/api/auth/logout", headers={"origin": "https://evil.example"})
    assert reply.status_code == 403
    reply = browser.http.post("/api/auth/logout", headers={"origin": "http://localhost:5173"})
    assert reply.status_code == 204


def test_answers_are_not_cached(browser):
    assert browser.get("/health", 200).headers["cache-control"] == "no-store"


def test_expected_errors_do_not_pile_up(browser):
    """One shared exception object would keep the memory of every failed request."""
    from app.services import token_service

    assert token_service.bad_link() is not token_service.bad_link()


def test_mail_server_certificate_is_checked(monkeypatch):
    import ssl

    seen = {}

    class Server:
        def __init__(self, *_, **__): ...
        def __enter__(self):
            return self

        def __exit__(self, *_): ...
        def starttls(self, context=None):
            seen["mode"] = context.verify_mode

        def send_message(self, message): ...

    monkeypatch.setattr(context_module.smtplib, "SMTP", Server)
    monkeypatch.setattr(context_module.settings, "smtp_starttls", True)
    context_module.deliver({"Subject": "x"})
    assert seen["mode"] == ssl.CERT_REQUIRED


def test_production_refuses_development_secrets():
    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(_env_file=None, app_env="production", frontend_url="https://app.example")
