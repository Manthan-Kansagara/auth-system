import os

import psycopg

# Before the app is imported: tests use their own database and Redis number. With "-n 4" every
# worker process gets a separate pair, so they cannot disturb each other.
WORKER = int(os.getenv("PYTEST_XDIST_WORKER", "gw0")[2:])
SERVER = os.getenv("TEST_DATABASE_SERVER", "postgres:postgres@127.0.0.1:5438")
DATABASE = f"auth_test_{WORKER}"

with psycopg.connect(f"postgresql://{SERVER}/postgres", autocommit=True) as server:
    server.execute(f"DROP DATABASE IF EXISTS {DATABASE} WITH (FORCE)")
    server.execute(f"CREATE DATABASE {DATABASE}")

os.environ.update(
    APP_ENV="test",
    # Losing the last commits in a crash does not matter here, and it is much faster.
    DATABASE_URL=f"postgresql+psycopg://{SERVER}/{DATABASE}?options=-csynchronous_commit%3Doff",
    REDIS_URL=f"{os.getenv('TEST_REDIS_SERVER', 'redis://127.0.0.1:6382')}/{15 - WORKER}",
    FRONTEND_URL="http://localhost:5173",
    CHECK_BREACHED_PASSWORDS="false",
    DEMO_IDP_BROWSER_URL="http://idp.test",
    DEMO_IDP_SERVER_URL="http://idp.test",
    GITHUB_CLIENT_ID="gh-id",
    GITHUB_CLIENT_SECRET="gh-secret",
)

import atexit
import re
from collections.abc import Iterator
from email.message import EmailMessage

import pyotp
import pytest
from alembic import command
from alembic.config import Config
from anyio.from_thread import start_blocking_portal
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.core import context, store
from app.db.session import SessionLocal, engine
from app.main import app
from app.models import Base, Role, User, UserRole
from app.services.admin_service import sync_system_roles

PASSWORD = "correct horse battery"
# One event loop for all requests. By default TestClient starts a new one for each request.
PORTAL_CONTEXT = start_blocking_portal()
PORTAL = PORTAL_CONTEXT.__enter__()
atexit.register(PORTAL_CONTEXT.__exit__, None, None, None)


@pytest.fixture(scope="session", autouse=True)
def schema() -> None:
    command.upgrade(Config("alembic.ini"), "head")  # the real migrations are tested too


@pytest.fixture(autouse=True)
def clean(schema: None) -> None:
    with engine.begin() as db:
        for table in reversed(Base.metadata.sorted_tables):
            db.execute(table.delete())  # faster than TRUNCATE for a handful of rows
    store.client.flushdb()
    with SessionLocal() as db:
        sync_system_roles(db)


class Mailbox(list[EmailMessage]):
    def to(self, email: str) -> list[EmailMessage]:
        return [m for m in self if m["To"] == email]

    def token(self, email: str) -> str:
        """The token in the newest email that has a link with one."""
        for mail in reversed(self.to(email)):
            body = mail.get_body(("plain",)).get_content()
            if found := re.search(r"#token=([\w-]+)", body):
                return found[1]
        raise AssertionError(f"no link was sent to {email}")

    def subjects(self, email: str) -> list[str]:
        return [m["Subject"].split(" - ")[0] for m in self.to(email)]


@pytest.fixture
def mail(monkeypatch: pytest.MonkeyPatch) -> Mailbox:
    box = Mailbox()
    monkeypatch.setattr(context, "deliver", box.append)
    return box


class Browser:
    """One browser: its own cookies, and the access token its JavaScript would hold."""

    def __init__(self, mail: Mailbox, agent: str = "Firefox") -> None:
        self.http = TestClient(
            app,
            base_url="http://localhost:5173",
            headers={"user-agent": agent},
            follow_redirects=False,
        )
        self.http.portal = PORTAL
        self.mail = mail
        self.email = ""
        self.totp: pyotp.TOTP | None = None
        self.backup_codes: list[str] = []

    def call(self, method: str, path: str, body: object = None, expect: int | None = None):
        reply = self.http.request(method, f"/api{path}", json=body)
        if expect is not None:
            assert reply.status_code == expect, reply.text
        return reply

    def get(self, path: str, expect: int | None = None):
        return self.call("GET", path, None, expect)

    def post(self, path: str, body: object = None, expect: int | None = None):
        return self.call("POST", path, body, expect)

    def use(self, access_token: str) -> None:
        self.http.headers["authorization"] = f"Bearer {access_token}"

    def signup(self, email: str, password: str = PASSWORD) -> "Browser":
        body = {"email": email, "name": "Test Person", "password": password}
        self.post("/auth/signup", body, 202)
        self.post(
            "/auth/verify-email", {"token": self.mail.token(email), "password": password}, 200
        )
        return self

    def login(self, email: str, password: str = PASSWORD, remember: bool = False) -> dict:
        body = {"email": email, "password": password, "remember": remember}
        data = self.post("/auth/login", body, 200).json()
        self.email = email
        if data["status"] == "ok":
            self.use(data["access_token"])
        return data

    def code(self) -> str:
        """A fresh code. Forget the last used step, as if 30 seconds had passed."""
        with SessionLocal() as db:
            db.execute(
                text("UPDATE users SET totp_last_step = 0 WHERE email = :e"), {"e": self.email}
            )
            db.commit()
        return self.totp.now()

    def enable_totp(self) -> list[str]:
        self.totp = pyotp.TOTP(self.post("/me/totp/setup", expect=200).json()["secret"])
        self.backup_codes = self.post("/me/totp/enable", {"code": self.code()}, 200).json()["codes"]
        return self.backup_codes

    @property
    def id(self) -> str:
        return self.get("/me", 200).json()["id"]


@pytest.fixture
def browser(mail: Mailbox) -> Iterator[Browser]:
    yield Browser(mail)


@pytest.fixture
def person(mail: Mailbox):
    """Make a signed-in person: person("ann@example.com")."""

    def make(email: str, agent: str = "Firefox") -> Browser:
        new = Browser(mail, agent).signup(email)
        new.login(email)
        return new

    return make


@pytest.fixture
def admin(person) -> Browser:
    boss = person("boss@example.com")
    grant("boss@example.com", "admin")
    boss.enable_totp()
    return boss


def grant(email: str, role: str) -> None:
    with SessionLocal() as db:
        user = db.scalars(select(User).where(User.email == email)).one()
        role_id = db.scalars(select(Role.id).where(Role.name == role)).one()
        db.add(UserRole(user_id=user.id, role_id=role_id))
        db.commit()


def sql(statement: str, **values: object) -> list:
    with engine.begin() as db:
        result = db.execute(text(statement), values)
        return list(result) if result.returns_rows else []


def no_recent_login() -> None:
    sql("UPDATE sessions SET proved_at = now() - interval '1 hour'")
