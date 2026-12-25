from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel

from app.schemas.common import Code, Email, Name, Out, Password, Token


class SignupIn(BaseModel):
    email: Email
    name: Name
    password: Password


class LoginIn(BaseModel):
    email: Email
    password: Password
    remember: bool = False


class EmailIn(BaseModel):
    email: Email


class TokenIn(BaseModel):
    token: Token


class TokenPasswordIn(BaseModel):
    token: Token
    password: Password


class MfaIn(BaseModel):
    mfa_token: Token
    code: Code


class PasskeyLoginIn(BaseModel):
    challenge_id: Token
    credential: dict[str, Any]
    remember: bool = True


class LoginOut(BaseModel):
    status: Literal["ok", "mfa_required"]
    access_token: str | None = None
    mfa_token: str | None = None


class ProviderOut(Out):
    name: str
    label: str


class UrlOut(BaseModel):
    url: str


class PasskeyOptionsOut(BaseModel):
    challenge_id: str
    options: dict[str, Any]


class MeOut(BaseModel):
    id: UUID
    email: str
    name: str
    created_at: datetime
    has_password: bool
    totp_enabled: bool
    session_mfa: bool
    admin_needs_mfa: bool
    permissions: list[str]


class ProfileIn(BaseModel):
    name: Name


class ChangePasswordIn(BaseModel):
    current_password: str = ""
    new_password: Password


class ProveIn(BaseModel):
    secret: Password


class SessionOut(BaseModel):
    id: UUID
    method: str
    mfa: bool
    ip: str
    user_agent: str
    created_at: datetime
    last_used_at: datetime
    current: bool


class CodeIn(BaseModel):
    code: Code


class TotpSetupOut(BaseModel):
    secret: str
    uri: str
    qr: str


class BackupCodesOut(BaseModel):
    codes: list[str]


class PasskeyIn(BaseModel):
    challenge_id: Token
    credential: dict[str, Any]
    name: Name


class PasskeyOut(Out):
    id: UUID
    name: str
    created_at: datetime
    last_used_at: datetime | None


class IdentityOut(Out):
    id: UUID
    provider: str
    email: str
    created_at: datetime


class SecurityOut(BaseModel):
    backup_codes_left: int
    passkeys: list[PasskeyOut]
    identities: list[IdentityOut]


class AuditOut(BaseModel):
    id: UUID
    created_at: datetime
    action: str
    actor_email: str | None
    target_id: UUID | None
    ip: str
    user_agent: str
    detail: dict[str, Any]
