"""Signup, sign-in, password reset and proving identity again."""

import uuid
from dataclasses import dataclass, field

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.context import Context
from app.core.errors import AppError
from app.core.security import check_password_rules, hash_password, now, verify_password
from app.core.store import rate_limit, read_challenge, reset_limit, save_challenge, take_challenge
from app.models import ApiKey, Identity, Passkey, User, UserSession
from app.services import audit_service, mfa_service, session_service, token_service
from app.services.session_service import Tokens

HOUR = 3600


@dataclass
class MfaNeeded:
    mfa_token: str
    status: str = field(default="mfa_required", init=False)


LoginResult = Tokens | MfaNeeded


def find_user(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email))


# --- signup ------------------------------------------------------------------


def signup(db: Session, ctx: Context, email: str, name: str, password: str) -> None:
    """Send a link. The account itself is created when the link is used.

    So nobody can prepare an account with someone else's address, and the reply is the
    same whether or not the address is already registered.
    """
    rate_limit("signup-ip", ctx.ip, 20, HOUR)
    rate_limit("signup-email", email, 5, HOUR)
    check_password_rules(password, email)
    password_hash = hash_password(password)  # before the lookup: equal time in both cases
    if find_user(db, email):
        ctx.send_mail(
            email,
            "You already have an account",
            "Someone tried to sign up with this address, but it already has an account. "
            "If it was you, sign in instead.",
            ("Sign in", f"{settings.frontend_url}/login"),
        )
        return
    token = token_service.issue(
        db, "signup", email, 24 * 60, data={"name": name, "password_hash": password_hash}
    )
    db.commit()
    ctx.send_mail(
        email,
        "Confirm your email address",
        "Use this link within 24 hours to create your account. "
        "If you did not sign up, ignore this message and nothing will happen.",
        ("Confirm email", token_service.link("/verify-email", token)),
    )


def confirm_signup(db: Session, ctx: Context, token: str, password: str) -> LoginResult:
    """The link proves the mailbox, the password proves who filled in the form.

    With the link alone, an attacker could sign up with your address and their password, and
    your click on "Confirm" would hand them a working account.
    """
    row = token_service.peek(db, "signup", token)
    rate_limit("signup-confirm", str(row.id), 10, HOUR)
    if not verify_password(password, row.data["password_hash"])[0]:
        raise AppError(
            400,
            "wrong_password",
            "That is not the password from the sign-up. You can sign up again",
        )
    row = token_service.redeem(db, "signup", token)
    user = create_user(db, ctx, row.email, row.data["name"], "password", row.data["password_hash"])
    row.data = {}  # the hash now lives in the users table only
    return finish_login(db, ctx, user, "password", remember=False)


def create_user(
    db: Session, ctx: Context, email: str, name: str, method: str, password_hash: str | None = None
) -> User:
    """The caller must have checked that the person owns this email address."""
    user = User(id=uuid.uuid4(), email=email, name=name, password_hash=password_hash)
    db.add(user)
    try:
        db.flush()
    except IntegrityError as error:
        db.rollback()
        raise AppError(
            409, "account_exists", "This account already exists. Sign in instead"
        ) from error
    audit_service.record(db, ctx, "signup", user.id, user.id, method=method)
    return user


# --- sign in -----------------------------------------------------------------


def login(db: Session, ctx: Context, email: str, password: str, remember: bool) -> LoginResult:
    pair = f"{email}|{ctx.ip}"
    rate_limit("login-ip", ctx.ip, 50, 900)  # one machine, many accounts
    rate_limit("login-pair", pair, 5, 900)  # one machine, one account
    rate_limit("login-email", email, 30, HOUR)  # many machines, one account
    user = find_user(db, email)
    correct, better_hash = verify_password(password, user.password_hash if user else None)
    if not user or not correct:
        audit_service.record(db, ctx, "login.failed", None, user.id if user else None)
        db.commit()
        raise AppError(401, "invalid_credentials", "Wrong email or password")
    reset_limit("login-pair", pair)
    if better_hash:
        user.password_hash = better_hash
    return finish_login(db, ctx, user, "password", remember)


def finish_login(
    db: Session, ctx: Context, user: User, method: str, remember: bool, strong: bool = False
) -> LoginResult:
    """Every way to sign in ends here, so none of them can skip the second step."""
    if not user.is_active:
        db.commit()
        raise AppError(403, "account_suspended", "This account is suspended")
    if user.totp_enabled and not strong:
        db.commit()
        data = {"user_id": str(user.id), "method": method, "remember": remember}
        return MfaNeeded(save_challenge("mfa", data))
    return session_service.create(db, ctx, user, method, mfa=strong, remember=remember)


def complete_mfa(db: Session, ctx: Context, mfa_token: str, code: str) -> Tokens:
    expired = AppError(401, "mfa_expired", "This sign-in took too long. Start again")
    data = read_challenge("mfa", mfa_token)
    if data is None:
        raise expired
    user_id = uuid.UUID(data["user_id"])
    try:
        kind = mfa_service.check_code(db, user_id, code)
    except AppError as error:
        db.rollback()
        if error.code == "wrong_code":
            audit_service.record(db, ctx, "login.mfa_failed", None, user_id)
            db.commit()
        raise
    # Only now is the challenge spent, so a typing mistake can be corrected.
    if take_challenge("mfa", mfa_token) is None:
        db.rollback()
        raise expired
    user = db.get_one(User, user_id)
    result = finish_login(db, ctx, user, data["method"], data["remember"], strong=True)
    if kind == "backup_code":
        left = mfa_service.backup_codes_left(db, user_id)
        ctx.send_mail(
            user.email, "A backup code was used", f"You have {left} unused backup codes left."
        )
    assert isinstance(result, Tokens)  # noqa: S101 - strong=True never asks for another step
    return result


# --- links by email ----------------------------------------------------------


def _limit_mail(ctx: Context, email: str) -> None:
    rate_limit("mail-ip", ctx.ip, 20, HOUR)
    rate_limit("mail-email", email, 5, HOUR)


def request_magic_link(db: Session, ctx: Context, email: str) -> None:
    _limit_mail(ctx, email)
    user = find_user(db, email)
    if user and user.is_active:
        token = token_service.issue(db, "magic_link", email, 15, user.id)
        db.commit()
        ctx.send_mail(
            email,
            "Your sign-in link",
            "Use this link within 15 minutes. If you did not ask for it, ignore this message.",
            ("Sign in", token_service.link("/magic-link", token)),
        )


def use_magic_link(db: Session, ctx: Context, token: str) -> LoginResult:
    row = token_service.redeem(db, "magic_link", token)
    user = db.get_one(User, row.user_id)
    if user.email != row.email:  # the address was changed after the link was sent
        raise token_service.bad_link()
    return finish_login(db, ctx, user, "magic_link", remember=True)


def request_password_reset(db: Session, ctx: Context, email: str) -> None:
    _limit_mail(ctx, email)
    user = find_user(db, email)
    if user and user.is_active:
        token = token_service.issue(db, "reset_password", email, 30, user.id)
        db.commit()
        ctx.send_mail(
            email,
            "Reset your password",
            "Use this link within 30 minutes. If you did not ask for it, ignore this message.",
            ("Choose a new password", token_service.link("/reset-password", token)),
        )


def reset_password(db: Session, ctx: Context, token: str, password: str) -> None:
    row = token_service.peek(db, "reset_password", token)
    user = db.get_one(User, row.user_id)
    if user.email != row.email:
        raise token_service.bad_link()
    check_password_rules(password, user.email)  # a weak password must not waste the link
    token_service.redeem(db, "reset_password", token)
    # Someone who was in the account may have added other ways to get back in.
    for credential in (Passkey, Identity, ApiKey):
        db.execute(delete(credential).where(credential.user_id == user.id))
    _set_password(db, ctx, user, password, keep=None)


def _set_password(
    db: Session, ctx: Context, user: User, password: str, keep: uuid.UUID | None
) -> None:
    user.password_hash = hash_password(password)
    # Whoever knew the old password is signed out, and older email links stop working.
    session_service.revoke_all(db, user.id, "password changed", keep=keep)
    token_service.discard(db, user.id)
    audit_service.record(db, ctx, "password.changed", user.id, user.id)
    db.commit()
    ctx.send_mail(
        user.email,
        "Your password was changed",
        "Other devices have been signed out. If this was not you, reset your password now: that "
        "also removes all passkeys, linked accounts and API keys.",
        ("Reset password", f"{settings.frontend_url}/forgot-password"),
    )


# --- while signed in ---------------------------------------------------------


def _check_current_password(db: Session, ctx: Context, user: User, password: str) -> None:
    rate_limit("reauth", str(user.id), 8, 900)
    if not verify_password(password, user.password_hash)[0]:
        audit_service.record(db, ctx, "reauth.failed", user.id, user.id)
        db.commit()
        raise AppError(400, "wrong_password", "That password is not correct")
    reset_limit("reauth", str(user.id))


def change_password(
    db: Session, ctx: Context, user: User, session: UserSession, current: str, new: str
) -> None:
    if user.password_hash:
        _check_current_password(db, ctx, user, current)
    else:
        require_recent_login(session)  # first password of a social-login account
    check_password_rules(new, user.email)
    _set_password(db, ctx, user, new, keep=session.id)


def prove_again(db: Session, ctx: Context, user: User, session: UserSession, secret: str) -> None:
    """Step-up: before a sensitive action, ask for the strongest thing the person has."""
    if user.totp_enabled:
        mfa_service.check_code(db, user.id, secret, allow_backup=False)
        session.mfa = True
    elif user.password_hash:
        _check_current_password(db, ctx, user, secret)
    else:
        raise AppError(400, "sign_in_again", "Sign out and in again to continue")
    session.proved_at = now()
    db.commit()


def require_recent_login(session: UserSession) -> None:
    if (now() - session.proved_at).total_seconds() > settings.recent_login_minutes * 60:
        raise AppError(403, "reauth_required", "Confirm that it is you to continue")
