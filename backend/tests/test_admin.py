import pytest

from app.core.config import settings
from scripts import seed
from tests.conftest import Browser, grant, sql


def role_id(admin, name):
    return next(r["id"] for r in admin.get("/admin/roles", 200).json() if r["name"] == name)


def test_admin_area_needs_permission_and_two_steps(person):
    ann = person("ann@example.com")
    assert ann.get("/admin/users", 403).json()["code"] == "forbidden"
    grant("ann@example.com", "admin")
    assert ann.get("/admin/users", 403).json()["code"] == "mfa_required"
    ann.enable_totp()
    ann.get("/admin/users", 200)


def test_support_can_look_but_not_touch(admin, person):
    support, ann = person("support@example.com"), person("ann@example.com")
    grant("support@example.com", "support")
    support.enable_totp()
    page = support.get("/admin/users?search=ANN@", 200).json()
    assert page["total"] == 1 and "password_hash" not in page["items"][0]
    assert support.get("/admin/users?search=%25", 200).json()["total"] == 0  # % is not a wildcard
    support.get("/admin/audit", 200)
    support.call("PUT", f"/admin/users/{ann.id}/active", {"active": False}, 403)
    support.call("PUT", f"/admin/users/{ann.id}/roles", {"role_ids": []}, 403)


def test_suspend(admin, person, mail):
    ann = person("ann@example.com")
    path = f"/admin/users/{ann.id}/active"
    admin.call("PUT", path, {"active": False}, 204)
    ann.get("/me", 401)
    ann.post("/auth/refresh", expect=401)
    body = {"email": "ann@example.com", "password": "correct horse battery"}
    assert ann.post("/auth/login", body, 403).json()["code"] == "account_suspended"
    admin.call("PUT", path, {"active": True}, 204)
    ann.get("/me", 401)  # old sessions stay closed
    ann.login("ann@example.com")


def test_reset_mfa_and_sign_out(admin, person, mail):
    ann = person("ann@example.com")
    ann.enable_totp()
    user = ann.id
    admin.post(f"/admin/users/{user}/reset-mfa", expect=204)
    ann.get("/me", 401)
    assert "Two-step verification was reset" in mail.subjects("ann@example.com")
    assert Browser(mail).login("ann@example.com")["status"] == "ok"
    ann.login("ann@example.com")
    admin.post(f"/admin/users/{user}/sign-out", expect=204)
    ann.get("/me", 401)


def test_custom_role(admin, person):
    ann = person("ann@example.com")
    body = {"name": "auditor", "description": "Reads the log", "permissions": ["audit:read"]}
    role = admin.post("/admin/roles", body, 201).json()
    admin.post("/admin/roles", body, 409)
    admin.post("/admin/roles", {**body, "name": "x-y", "permissions": ["everything"]}, 422)
    admin.call("PUT", f"/admin/users/{ann.id}/roles", {"role_ids": [role["id"]]}, 204)
    ann.enable_totp()
    ann.get("/admin/audit", 200)
    ann.get("/admin/users", 403)
    changed = {**body, "permissions": ["users:read"]}
    admin.call("PUT", f"/admin/roles/{role['id']}", changed, 200)
    ann.get("/admin/audit", 403)  # takes effect immediately
    ann.get("/admin/users", 200)
    admin.call("DELETE", f"/admin/roles/{role['id']}", expect=204)
    ann.get("/admin/users", 403)


def test_built_in_roles_are_protected(admin):
    role = role_id(admin, "admin")
    admin.call("DELETE", f"/admin/roles/{role}", expect=403)
    admin.call("PUT", f"/admin/roles/{role}", {"name": "admin", "permissions": []}, 403)


@pytest.fixture
def role_manager(admin, person):
    """Someone who may manage roles, but has no other power."""
    eve = person("eve@example.com")
    body = {"name": "role-manager", "permissions": ["roles:manage", "users:read"]}
    role = admin.post("/admin/roles", body, 201).json()["id"]
    admin.call("PUT", f"/admin/users/{eve.id}/roles", {"role_ids": [role]}, 204)
    eve.enable_totp()
    return eve, role


def test_no_privilege_escalation(admin, role_manager, person):
    eve, own_role = role_manager
    friend = person("friend@example.com")
    top = role_id(admin, "admin")
    everything = {"name": "role-manager", "permissions": ["roles:manage", "users:manage"]}
    eve.call("PUT", f"/admin/users/{eve.id}/roles", {"role_ids": [top]}, 403)
    eve.call("PUT", f"/admin/users/{friend.id}/roles", {"role_ids": [top]}, 403)
    eve.call("PUT", f"/admin/roles/{own_role}", everything, 403)
    eve.post("/admin/roles", {**everything, "name": "new-role"}, 403)
    eve.call("PUT", f"/admin/users/{admin.id}/roles", {"role_ids": []}, 403)
    eve.call("PUT", f"/admin/users/{friend.id}/roles", {"role_ids": [own_role]}, 204)


def test_admins_cannot_act_on_themselves_or_leave_nobody(admin):
    admin.call("PUT", f"/admin/users/{admin.id}/active", {"active": False}, 403)
    assert admin.call("DELETE", "/me", expect=409).json()["code"] == "last_admin"


def test_a_suspended_admin_does_not_count(admin, person):
    person("second@example.com")
    grant("second@example.com", "admin")
    sql("UPDATE users SET is_active = false WHERE email = 'second@example.com'")
    assert admin.call("DELETE", "/me", expect=409).json()["code"] == "last_admin"


def test_two_steps_for_admins_can_be_switched_off(person, monkeypatch):
    ann = person("ann@example.com")
    grant("ann@example.com", "admin")
    assert ann.get("/me", 200).json()["admin_needs_mfa"] is True
    monkeypatch.setattr(settings, "admin_requires_mfa", False)
    assert ann.get("/me", 200).json()["admin_needs_mfa"] is False
    ann.get("/admin/users", 200)


def test_first_admin_comes_from_the_settings(browser, monkeypatch):
    monkeypatch.setattr(settings, "admin_email", "First@example.com")
    monkeypatch.setattr(settings, "admin_password", "correct horse battery")
    seed.main()
    seed.main()  # running it again changes nothing
    browser.login("first@example.com")
    assert "roles:manage" in browser.get("/me", 200).json()["permissions"]


def test_people_do_not_see_the_address_of_an_admin(admin, person):
    ann = person("ann@example.com")
    admin.post(f"/admin/users/{ann.id}/sign-out", expect=204)
    ann.login("ann@example.com")
    events = {e["action"]: e for e in ann.get("/me/activity", 200).json()}
    seen = events["user.signed_out"]
    assert (seen["actor_email"], seen["ip"], seen["user_agent"]) == ("an administrator", "", "")
    assert events["login.success"]["ip"]


def test_audit_log(admin, person):
    ann = person("ann@example.com")
    ann.post("/auth/login", {"email": "ann@example.com", "password": "nope"}, 401)
    admin.call("PUT", f"/admin/users/{ann.id}/active", {"active": False}, 204)
    [event] = admin.get("/admin/audit?action=user.suspended", 200).json()
    assert event["actor_email"] == "boss@example.com" and event["ip"]
    assert admin.get("/admin/audit?action=login.failed", 200).json()
    everything = str(sql("SELECT action, detail FROM audit_logs"))
    assert "nope" not in everything and "correct horse" not in everything
