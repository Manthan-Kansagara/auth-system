import pytest

from tests.authenticator import Authenticator
from tests.conftest import Browser, no_recent_login, sql
from tests.test_mfa_passkeys import add_passkey


@pytest.fixture
def team(person, mail):
    """An organization with one person in every role."""
    owner = person("owner@example.com")
    org = owner.post("/orgs", {"name": "Acme"}, 201).json()["id"]
    people = {"owner": owner}
    for role in ("admin", "member", "viewer"):
        email = f"{role}@example.com"
        people[role] = person(email)
        owner.post(f"/orgs/{org}/invitations", {"email": email, "role": role}, 201)
        people[role].post("/invitations/accept", {"token": mail.token(email)}, 200)
    people["outsider"] = person("outsider@example.com")
    return org, people


# What each role gets for each action. This table is the specification.
MATRIX = [
    # method, path, body,                                owner admin member viewer outsider
    ("GET", "", None, (200, 200, 200, 200, 404)),
    ("GET", "/members", None, (200, 200, 200, 200, 404)),
    ("GET", "/projects", None, (200, 200, 200, 200, 404)),
    ("POST", "/projects", {"name": "P"}, (201, 201, 201, 403, 404)),
    ("GET", "/invitations", None, (200, 200, 403, 403, 404)),
    ("GET", "/activity", None, (200, 200, 403, 403, 404)),
    ("PUT", "", {"name": "New", "require_mfa": False}, (204, 204, 403, 403, 404)),
]


@pytest.mark.parametrize(("method", "path", "body", "expected"), MATRIX)
def test_role_matrix(team, method, path, body, expected):
    org, people = team
    got = tuple(p.call(method, f"/orgs/{org}{path}", body).status_code for p in people.values())
    assert got == expected


def test_only_the_owner_deletes(team):
    org, people = team
    for role in ("admin", "member", "viewer"):
        people[role].call("DELETE", f"/orgs/{org}", expect=403)
    people["owner"].call("DELETE", f"/orgs/{org}", expect=204)


def test_members_change_only_their_own_projects(team):
    org, people = team
    mine = people["member"].post(f"/orgs/{org}/projects", {"name": "Mine"}, 201).json()["id"]
    theirs = people["owner"].post(f"/orgs/{org}/projects", {"name": "Theirs"}, 201).json()["id"]
    new = {"name": "Renamed"}
    people["member"].call("PATCH", f"/orgs/{org}/projects/{mine}", new, 200)
    people["member"].call("PATCH", f"/orgs/{org}/projects/{theirs}", new, 403)
    people["member"].call("DELETE", f"/orgs/{org}/projects/{theirs}", expect=403)
    people["admin"].call("PATCH", f"/orgs/{org}/projects/{mine}", new, 200)


def test_an_id_from_another_organization_is_not_found(team):
    """IDOR: a valid id, asked for through an organization the attacker owns."""
    org, people = team
    project = people["owner"].post(f"/orgs/{org}/projects", {"name": "Secret"}, 201).json()["id"]
    evil = people["outsider"]
    other = evil.post("/orgs", {"name": "Evil"}, 201).json()["id"]
    evil.call("PATCH", f"/orgs/{other}/projects/{project}", {"name": "x"}, 404)
    evil.call("DELETE", f"/orgs/{other}/projects/{project}", expect=404)


def test_admin_cannot_raise_anyone_to_their_own_level(team):
    org, people = team
    admin, members = people["admin"], f"/orgs/{org}/members"
    admin.call("PUT", f"{members}/{people['member'].id}", {"role": "admin"}, 403)
    admin.call("PUT", f"{members}/{admin.id}", {"role": "owner"}, 403)
    admin.call("PUT", f"{members}/{people['owner'].id}", {"role": "viewer"}, 403)
    admin.call("DELETE", f"{members}/{people['owner'].id}", expect=403)
    invite = {"email": "friend@example.com", "role": "admin"}
    admin.post(f"/orgs/{org}/invitations", invite, 403)
    admin.call("PUT", f"{members}/{people['member'].id}", {"role": "viewer"}, 204)


def test_an_organization_keeps_an_owner(team):
    org, people = team
    owner, admin = people["owner"], people["admin"]
    owner.call("DELETE", f"/orgs/{org}/members/{owner.id}", expect=409)
    owner.call("PUT", f"/orgs/{org}/members/{owner.id}", {"role": "member"}, 409)
    assert owner.call("DELETE", "/me", expect=409).json()["code"] == "last_owner"
    owner.call("PUT", f"/orgs/{org}/members/{admin.id}", {"role": "owner"}, 204)
    owner.call("DELETE", f"/orgs/{org}/members/{owner.id}", expect=204)
    owner.get(f"/orgs/{org}", 404)


def test_members_can_leave_but_not_remove_others(team):
    org, people = team
    member, viewer = people["member"], people["viewer"]
    member.call("DELETE", f"/orgs/{org}/members/{viewer.id}", expect=403)
    member.call("DELETE", f"/orgs/{org}/members/{member.id}", expect=204)
    member.get(f"/orgs/{org}", 404)


def test_invitation_is_only_for_the_invited_address(team, mail, person):
    org, people = team
    owner = people["owner"]
    invite = owner.post(f"/orgs/{org}/invitations", {"email": "new@example.com"}, 201).json()
    old = mail.token("new@example.com")
    people["outsider"].post("/invitations/accept", {"token": old}, 404)
    owner.post(f"/orgs/{org}/invitations", {"email": "new@example.com", "role": "viewer"}, 201)
    token = mail.token("new@example.com")
    new = person("new@example.com")
    new.post("/invitations/accept", {"token": old}, 404)  # replaced by the second one
    assert new.post("/invitations/preview", {"token": token}, 200).json() == {
        "organization": "Acme",
        "role": "viewer",
    }
    owner.call("DELETE", f"/orgs/{org}/invitations/{invite['id']}", expect=404)
    [open_invite] = owner.get(f"/orgs/{org}/invitations", 200).json()
    owner.call("DELETE", f"/orgs/{org}/invitations/{open_invite['id']}", expect=204)
    new.post("/invitations/accept", {"token": token}, 404)


def test_organization_can_require_two_steps(team):
    org, people = team
    owner, member = people["owner"], people["member"]
    policy = {"name": "Acme", "require_mfa": True}
    owner.call("PUT", f"/orgs/{org}", policy, 409)  # would lock the owner out
    owner.enable_totp()
    owner.call("PUT", f"/orgs/{org}", policy, 204)
    assert member.get(f"/orgs/{org}/projects", 403).json()["code"] == "mfa_required"
    member.enable_totp()
    member.get(f"/orgs/{org}/projects", 200)


def test_admin_cannot_replace_an_invitation_from_the_owner(team):
    org, people = team
    path, bob = f"/orgs/{org}/invitations", "bob@example.com"
    people["owner"].post(path, {"email": bob, "role": "admin"}, 201)
    people["admin"].post(path, {"email": bob, "role": "viewer"}, 403)
    assert people["owner"].get(path, 200).json()[0]["role"] == "admin"


def test_leaving_never_needs_two_steps(team):
    org, people = team
    people["owner"].enable_totp()
    people["owner"].call("PUT", f"/orgs/{org}", {"name": "Acme", "require_mfa": True}, 204)
    people["member"].post(f"/orgs/{org}/leave", expect=204)
    assert people["member"].get("/orgs", 200).json() == []
    people["owner"].post(f"/orgs/{org}/leave", expect=409)


def test_passkey_owner_can_use_keys_where_two_steps_are_required(team, mail):
    org, people = team
    owner = people["owner"]
    robot = script(mail, make_key(owner, org, ["projects:read"])["secret"])
    owner.enable_totp()
    add_passkey(owner, Authenticator())
    owner.call("PUT", f"/orgs/{org}", {"name": "Acme", "require_mfa": True}, 204)
    owner.post("/me/totp/disable", {"code": owner.code()}, 204)
    robot.get(f"/orgs/{org}/projects", 200)


# --- API keys ----------------------------------------------------------------


def make_key(browser, org, scopes, expect=201):
    body = {"name": "CI", "scopes": scopes}
    return browser.post(f"/orgs/{org}/api-keys", body, expect).json()


def script(mail, secret) -> Browser:
    robot = Browser(mail, "curl")
    robot.use(secret)
    return robot


def test_api_key_scopes(team, mail):
    org, people = team
    owner = people["owner"]
    reader = script(mail, make_key(owner, org, ["projects:read"])["secret"])
    reader.get(f"/orgs/{org}/projects", 200)
    reader.post(f"/orgs/{org}/projects", {"name": "x"}, 403)
    writer = script(mail, make_key(owner, org, ["projects:write"])["secret"])
    writer.post(f"/orgs/{org}/projects", {"name": "x"}, 201)
    # A key is not a person: no account, member, key or admin endpoints.
    for path in ("/me", "/orgs", f"/orgs/{org}/members", f"/orgs/{org}/api-keys", "/admin/users"):
        writer.get(path, 403)
    writer.post(f"/orgs/{org}/api-keys", {"name": "x", "scopes": ["projects:read"]}, 403)
    writer.call("DELETE", "/me", expect=403)
    other = owner.post("/orgs", {"name": "Second"}, 201).json()["id"]
    writer.get(f"/orgs/{other}/projects", 404)  # one key, one organization


def test_api_key_never_exceeds_the_role(team, mail):
    org, people = team
    make_key(people["viewer"], org, ["projects:write"], expect=403)
    member = people["member"]
    robot = script(mail, make_key(member, org, ["projects:write"])["secret"])
    theirs = people["owner"].post(f"/orgs/{org}/projects", {"name": "T"}, 201).json()["id"]
    robot.call("DELETE", f"/orgs/{org}/projects/{theirs}", expect=403)
    people["owner"].call("PUT", f"/orgs/{org}/members/{member.id}", {"role": "viewer"}, 204)
    robot.post(f"/orgs/{org}/projects", {"name": "x"}, 403)  # follows the new role at once


def test_api_key_end_of_life(team, mail):
    org, people = team
    member = people["member"]
    key = make_key(member, org, ["projects:read"])
    robot = script(mail, key["secret"])
    listed = member.get(f"/orgs/{org}/api-keys", 200)
    assert key["secret"] not in listed.text and listed.json()[0]["prefix"] == key["secret"][:10]
    people["owner"].call("DELETE", f"/orgs/{org}/api-keys/{key['id']}", expect=404)
    member.call("DELETE", f"/orgs/{org}/api-keys/{key['id']}", expect=204)
    robot.get(f"/orgs/{org}/projects", 401)
    expired = script(mail, make_key(member, org, ["projects:read"])["secret"])
    expired.get("/whoami", 200)
    sql("UPDATE api_keys SET expires_at = now()")
    expired.get("/whoami", 401)
    removed = script(mail, make_key(member, org, ["projects:read"])["secret"])
    people["owner"].call("DELETE", f"/orgs/{org}/members/{member.id}", expect=204)
    removed.get("/whoami", 401)


def test_new_api_key_needs_a_recent_login(team):
    org, people = team
    no_recent_login()
    assert make_key(people["owner"], org, ["projects:read"], 403)["code"] == "reauth_required"
