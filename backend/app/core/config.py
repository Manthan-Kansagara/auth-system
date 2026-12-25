from functools import lru_cache
from typing import Literal, Self

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Public values that make local setup work without a .env file. Production refuses them.
DEV_JWT_SECRET = "development-only-jwt-secret-change-me-please"  # noqa: S105
DEV_ENCRYPTION_KEY = "ZGV2ZWxvcG1lbnQtb25seS1rZXktMzItYnl0ZXMhISE="


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore")

    app_name: str = "AuthKit Demo"
    app_env: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+psycopg://postgres:postgres@127.0.0.1:5438/auth"
    redis_url: str = "redis://127.0.0.1:6382/0"
    frontend_url: str = "http://localhost:5173"

    jwt_secret: str = DEV_JWT_SECRET
    encryption_key: str = DEV_ENCRYPTION_KEY  # Fernet key, protects authenticator secrets at rest

    access_token_minutes: int = 10
    session_days: int = 30  # "remember me"
    short_session_hours: int = 12
    idle_days: int = 14  # a refresh token unused for this long stops working
    refresh_grace_seconds: int = 10
    recent_login_minutes: int = 10

    admin_email: str = ""  # the first admin, created by scripts/seed.py
    admin_password: str = ""
    admin_requires_mfa: bool = True
    check_breached_passwords: bool = True

    smtp_host: str = "127.0.0.1"
    smtp_port: int = 1025
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = False
    mail_from: str = "AuthKit Demo <no-reply@authkit.example>"

    google_client_id: str = ""
    google_client_secret: str = ""
    github_client_id: str = ""
    github_client_secret: str = ""
    # The demo provider has one address for the browser and one for the API container.
    demo_idp_browser_url: str = ""
    demo_idp_server_url: str = ""

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @model_validator(mode="after")
    def refuse_unsafe_production(self) -> Self:
        if not self.is_production:
            return self
        problems = []
        if self.jwt_secret == DEV_JWT_SECRET or len(self.jwt_secret) < 32:
            problems.append("JWT_SECRET must be a new random value of at least 32 characters")
        if self.encryption_key == DEV_ENCRYPTION_KEY:
            problems.append("ENCRYPTION_KEY must be a new Fernet key")
        if not self.frontend_url.startswith("https://"):
            problems.append("FRONTEND_URL must use https")
        if self.demo_idp_browser_url or self.demo_idp_server_url:
            problems.append("the demo identity provider must be off")
        if problems:
            raise ValueError("; ".join(problems))
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
