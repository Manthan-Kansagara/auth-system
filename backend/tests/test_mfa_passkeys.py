from concurrent.futures import ThreadPoolExecutor

import pyotp

from tests.authenticator import Authenticator
from tests.conftest import Browser, no_recent_login, sql


def start_login(browser, email="ann@example.com") -> str:
    data = browser.login(email)
    assert data["status"] == "mfa_required" and data["access_token"] is None
    return data["mfa_token"]


def test_login_with_authenticator_code(person, mail):
    ann = person("ann@example.com")
    ann.enable_totp()
    fresh = Browser(mail)
    token = start_login(fresh)
    assert "refresh_token" not in fresh.http.cookies  # nothing before the second step
    fresh.post("/auth/mfa", {"mfa_token": token, "code": "000000"}, 400)
    code = ann.code()
    data = fresh.post("/auth/mfa", {"mfa_token": token, "code": code}, 200).json()
    fresh.use(data["access_token"])
    assert fresh.get("/me", 200).json()["session_mfa"] is True
    # The challenge is spent, and so is the code.
    fresh.post("/auth/mfa", {"mfa_token": token, "code": ann.code()}, 401)
    ann.code()
    again = start_login(fresh)
    used = ann.totp.now()
    fresh.post("/auth/mfa", {"mfa_token": again, "code": used}, 200)
    fresh.post("/auth/mfa", {"mfa_token": start_login(fresh), "code": used}, 400)


def test_one_code_cannot_open_two_sessions_at_once(person, mail):
    ann = person("ann@example.com")
    ann.enable_totp()
    tokens = [start_login(Browser(mail)) for _ in range(4)]
    code = ann.code()

    def attempt(token):
        return Browser(mail).post("/auth/mfa", {"mfa_token": token, "code": code}).status_code

    with ThreadPoolExecutor(4) as pool:
        assert sorted(pool.map(attempt, tokens)) == [200, 400, 400, 400]


def test_every_way_in_asks_for_the_second_step(person, mail):
    ann = person("ann@example.com")
    ann.enable_totp()
    fresh = Browser(mail)
    fresh.post("/auth/magic-link", {"email": "ann@example.com"}, 202)
    link = {"token": mail.token("ann@example.com")}
    assert fresh.post("/auth/magic-link/verify", link, 200).json()["status"] == "mfa_required"
    fresh.post("/auth/forgot-password", {"email": "ann@example.com"}, 202)
    body = {"token": mail.token("ann@example.com"), "password": "a brand new password"}
    fresh.post("/auth/reset-password", body, 204)
    assert fresh.login("ann@example.com", body["password"])["status"] == "mfa_required"


def test_code_guessing_is_stopped_across_logins(person, mail):
    ann = person("ann@example.com")
    ann.enable_totp()
    fresh = Browser(mail)
    for _ in range(8):  # a new password login must not give new guesses
        fresh.post("/auth/mfa", {"mfa_token": start_login(fresh), "code": "000000"}, 400)
    token = start_login(fresh)
    fresh.post("/auth/mfa", {"mfa_token": token, "code": ann.code()}, 429)


def test_backup_codes_work_once(person, mail):
    ann = person("ann@example.com")
    codes = ann.enable_totp()
    assert len(set(codes)) == 10
    fresh = Browser(mail)
    fresh.post("/auth/mfa", {"mfa_token": start_login(fresh), "code": codes[0].upper()}, 200)
    fresh.post("/auth/mfa", {"mfa_token": start_login(fresh), "code": codes[0]}, 400)
    assert "A backup code was used" in mail.subjects("ann@example.com")
    assert ann.get("/me/security", 200).json()["backup_codes_left"] == 9
    new = ann.post("/me/totp/backup-codes", {"code": ann.code()}, 200).json()["codes"]
    assert not set(new) & set(codes)
    fresh.post("/auth/mfa", {"mfa_token": start_login(fresh), "code": codes[1]}, 400)


def test_secrets_are_not_stored_in_plain_text(person):
    ann = person("ann@example.com")
    codes = ann.enable_totp()
    [(secret,)] = sql("SELECT totp_secret FROM users")
    assert ann.totp.secret not in secret
    stored = {row[0] for row in sql("SELECT code_hash FROM backup_codes")}
    assert not stored & set(codes)


def test_enable_needs_a_correct_code_and_disable_too(person, mail):
    ann = person("ann@example.com")
    ann.totp = pyotp.TOTP(ann.post("/me/totp/setup", expect=200).json()["secret"])
    ann.post("/me/totp/enable", {"code": "000000"}, 400)
    assert Browser(mail).login("ann@example.com")["status"] == "ok"
    ann.post("/me/totp/enable", {"code": ann.code()}, 200)
    ann.post("/me/totp/setup", expect=409)  # an active secret cannot be replaced
    ann.post("/me/totp/disable", {"code": "000000"}, 400)
    ann.post("/me/totp/disable", {"code": ann.code()}, 204)
    assert ann.get("/me", 200).json()["session_mfa"] is False
    assert Browser(mail).login("ann@example.com")["status"] == "ok"


def test_a_code_is_proof_enough_to_turn_it_off(person):
    """Asking for a second code would fail: the first one has just been used up."""
    ann = person("ann@example.com")
    ann.enable_totp()
    no_recent_login()
    ann.post("/me/totp/backup-codes", {"code": ann.code()}, 200)
    ann.post("/me/totp/disable", {"code": ann.code()}, 204)


def test_proving_again_uses_the_strongest_factor(person):
    ann = person("ann@example.com")
    ann.enable_totp()
    no_recent_login()
    ann.post("/me/prove", {"secret": "correct horse battery"}, 400)
    ann.post("/me/prove", {"secret": ann.code()}, 204)


# --- passkeys ----------------------------------------------------------------


def add_passkey(browser, device, expect=201, **changes):
    data = browser.post("/me/passkeys/options", expect=200).json()
    body = {
        "challenge_id": data["challenge_id"],
        "credential": device.create(data["options"], **changes),
        "name": "Laptop",
    }
    return browser.post("/me/passkeys", body, expect), body


def passkey_login(browser, device, expect=200, **changes):
    data = browser.post("/auth/passkey/options", expect=200).json()
    credential = device.sign(data["options"], **changes)
    body = {"challenge_id": data["challenge_id"], "credential": credential}
    return browser.post("/auth/passkey/verify", body, expect), body


def test_passkey_login_without_email_or_code(person, mail):
    ann, device, fresh = person("ann@example.com"), Authenticator(), Browser(mail)
    ann.enable_totp()
    add_passkey(ann, device)
    reply, body = passkey_login(fresh, device)
    assert reply.json()["status"] == "ok"  # a passkey is already two factors
    fresh.use(reply.json()["access_token"])
    me = fresh.get("/me", 200).json()
    assert me["email"] == "ann@example.com" and me["session_mfa"] is True
    fresh.post("/auth/passkey/verify", body, 400)  # the same answer cannot be replayed


def test_passkey_from_a_fake_site_is_refused(person, mail):
    ann, device = person("ann@example.com"), Authenticator()
    add_passkey(ann, device, expect=400, origin="https://evil.example")
    add_passkey(ann, device)
    passkey_login(Browser(mail), device, expect=400, origin="https://evil.example")


def test_passkey_attacks(person, mail):
    ann, device = person("ann@example.com"), Authenticator()
    add_passkey(ann, Authenticator(verifies_user=False), expect=400)
    add_passkey(ann, device)
    add_passkey(ann, device, expect=409)
    passkey_login(Browser(mail), Authenticator(), expect=400)  # unknown device
    impostor = Authenticator()
    impostor.id = device.id  # right id, wrong private key
    impostor.count = 50
    passkey_login(Browser(mail), impostor, expect=400)
    device.count = 0  # a cloned key falls behind the counter
    passkey_login(Browser(mail), device, expect=400)


def test_passkey_challenge_belongs_to_one_person(person):
    ann, bob = person("ann@example.com"), person("bob@example.com")
    data = ann.post("/me/passkeys/options", expect=200).json()
    body = {
        "challenge_id": data["challenge_id"],
        "credential": Authenticator().create(data["options"]),
        "name": "Laptop",
    }
    bob.post("/me/passkeys", body, 400)


def test_remove_passkey(person, mail):
    ann, bob, device = person("ann@example.com"), person("bob@example.com"), Authenticator()
    passkey_id = add_passkey(ann, device)[0].json()["id"]
    bob.call("DELETE", f"/me/passkeys/{passkey_id}", expect=404)
    ann.call("DELETE", f"/me/passkeys/{passkey_id}", expect=204)
    passkey_login(Browser(mail), device, expect=400)
