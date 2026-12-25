"""Authenticator app codes (TOTP) and backup codes."""

import hashlib
import hmac
import secrets
import time
import uuid

import pyotp
import segno
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.context import Context
from app.core.errors import AppError
from app.core.security import decrypt, encrypt, now
from app.core.store import rate_limit, reset_limit
from app.models import BackupCode, User, UserSession
from app.services import audit_service


def wrong_code() -> AppError:
    return AppError(400, "wrong_code", "That code is not correct")


_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # without look-alikes: i l o 0 1


def _hash_code(code: str) -> str:
    # Backup codes are shorter than tokens, so a leaked table alone must not be enough to guess.
    clean = code.lower().replace("-", "").replace(" ", "")
    return hmac.new(settings.encryption_key.encode(), clean.encode(), hashlib.sha256).hexdigest()


def start_setup(db: Session, user: User) -> dict[str, str]:
    if user.totp_enabled:
        raise AppError(409, "already_enabled", "Two-step verification is already on")
    secret = pyotp.random_base32()
    user.totp_secret = encrypt(secret)
    db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(user.email, issuer_name=settings.app_name)
    qr = segno.make(uri).svg_data_uri(scale=5, border=2)
    return {"secret": secret, "uri": uri, "qr": qr}


def _check_totp(user: User, code: str) -> bool:
    if not user.totp_secret:
        return False
    totp = pyotp.TOTP(decrypt(user.totp_secret))
    current = int(time.time()) // 30
    for step in (current - 1, current, current + 1):  # allow a clock that is 30 seconds off
        if step > user.totp_last_step and hmac.compare_digest(totp.generate_otp(step), code):
            user.totp_last_step = step  # this code, and older ones, stop working
            return True
    return False


def check_code(db: Session, user_id: uuid.UUID, code: str, allow_backup: bool = True) -> str:
    """Accept a TOTP or backup code once. Returns which kind it was. The caller commits."""
    rate_limit("mfa", str(user_id), 8, 900)  # 6 digits are guessable without this
    # Lock the row and read it fresh: two requests must not both accept the same code.
    user = db.scalar(
        select(User)
        .where(User.id == user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if user is None:
        raise wrong_code()
    code = code.strip().replace(" ", "")
    if code.isascii() and code.isdigit() and len(code) == 6:
        if _check_totp(user, code):
            reset_limit("mfa", str(user_id))
            return "totp"
    elif allow_backup and user.totp_enabled:
        used = db.scalar(
            update(BackupCode)
            .where(
                BackupCode.user_id == user_id,
                BackupCode.code_hash == _hash_code(code),
                BackupCode.used_at.is_(None),
            )
            .values(used_at=now())
            .returning(BackupCode.id)
        )
        if used:
            reset_limit("mfa", str(user_id))
            return "backup_code"
    raise wrong_code()


def _new_backup_codes(db: Session, user: User) -> list[str]:
    db.execute(delete(BackupCode).where(BackupCode.user_id == user.id))
    codes = []
    for _ in range(10):
        raw = "".join(secrets.choice(_ALPHABET) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
        db.add(BackupCode(user_id=user.id, code_hash=_hash_code(raw)))
    return codes


def enable(db: Session, ctx: Context, user: User, session: UserSession, code: str) -> list[str]:
    if user.totp_enabled:
        raise AppError(409, "already_enabled", "Two-step verification is already on")
    check_code(db, user.id, code)
    user.totp_enabled = True
    session.mfa = True  # the person has just used the second factor here
    codes = _new_backup_codes(db, user)
    audit_service.record(db, ctx, "mfa.enabled", user.id, user.id)
    db.commit()
    ctx.send_mail(
        user.email, "Two-step verification is on", "An authenticator app now protects your account."
    )
    return codes


def regenerate_backup_codes(db: Session, ctx: Context, user: User, code: str) -> list[str]:
    if not user.totp_enabled:
        raise AppError(409, "not_enabled", "Two-step verification is off")
    check_code(db, user.id, code)
    codes = _new_backup_codes(db, user)
    audit_service.record(db, ctx, "mfa.backup_codes_renewed", user.id, user.id)
    db.commit()
    return codes


def remove(db: Session, user: User) -> None:
    user.totp_enabled = False
    user.totp_secret = None
    db.execute(delete(BackupCode).where(BackupCode.user_id == user.id))
    # Open sessions no longer count as "two steps", unless a passkey was used.
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.method != "passkey")
        .values(mfa=False)
    )


def disable(db: Session, ctx: Context, user: User, code: str) -> None:
    if not user.totp_enabled:
        raise AppError(409, "not_enabled", "Two-step verification is off")
    check_code(db, user.id, code)
    remove(db, user)
    audit_service.record(db, ctx, "mfa.disabled", user.id, user.id)
    db.commit()
    ctx.send_mail(
        user.email,
        "Two-step verification is off",
        "Your account is now protected by one step only. If this was not you, reset your password.",
        ("Reset password", f"{settings.frontend_url}/forgot-password"),
    )


def backup_codes_left(db: Session, user_id: uuid.UUID) -> int:
    query = (
        select(func.count())
        .select_from(BackupCode)
        .where(BackupCode.user_id == user_id, BackupCode.used_at.is_(None))
    )
    return db.scalar(query) or 0
