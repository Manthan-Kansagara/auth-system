"""Passkeys (WebAuthn): sign in with a fingerprint, face or device PIN."""

import json
import uuid
from typing import Any
from urllib.parse import urlsplit

import webauthn
from sqlalchemy import select
from sqlalchemy.orm import Session
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.core.config import settings
from app.core.context import Context
from app.core.errors import AppError, not_found
from app.core.security import now
from app.core.store import rate_limit, save_challenge, take_challenge
from app.models import Passkey, User
from app.services import audit_service, auth_service

RP_ID = urlsplit(settings.frontend_url).hostname or "localhost"


def failed() -> AppError:
    return AppError(400, "passkey_failed", "This passkey could not be verified")


def registration_options(db: Session, user: User) -> dict[str, Any]:
    existing = db.scalars(select(Passkey.credential_id).where(Passkey.user_id == user.id))
    options = webauthn.generate_registration_options(
        rp_id=RP_ID,
        rp_name=settings.app_name,
        user_id=user.id.bytes,
        user_name=user.email,
        user_display_name=user.name,
        # Stored on the device together with the account, so no email is needed to sign in.
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=c) for c in existing],
    )
    data = {"challenge": bytes_to_base64url(options.challenge), "user_id": str(user.id)}
    return {
        "challenge_id": save_challenge("passkey-new", data),
        "options": json.loads(webauthn.options_to_json(options)),
    }


def register(
    db: Session, ctx: Context, user: User, challenge_id: str, credential: dict[str, Any], name: str
) -> Passkey:
    data = take_challenge("passkey-new", challenge_id)
    if data is None or data["user_id"] != str(user.id):
        raise failed()
    try:
        result = webauthn.verify_registration_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(data["challenge"]),
            expected_rp_id=RP_ID,
            expected_origin=settings.frontend_url,
            require_user_verification=True,
        )
    except WebAuthnException as error:
        raise failed() from error
    if db.scalar(select(Passkey.id).where(Passkey.credential_id == result.credential_id)):
        raise AppError(409, "passkey_exists", "This passkey is already registered")
    passkey = Passkey(
        user_id=user.id,
        name=name,
        credential_id=result.credential_id,
        public_key=result.credential_public_key,
        sign_count=result.sign_count,
    )
    db.add(passkey)
    audit_service.record(db, ctx, "passkey.added", user.id, user.id, name=name)
    db.commit()
    ctx.send_mail(user.email, "A passkey was added", f'"{name}" can now sign in to your account.')
    return passkey


def login_options(ctx: Context) -> dict[str, Any]:
    rate_limit("passkey-ip", ctx.ip, 60, 900)
    options = webauthn.generate_authentication_options(
        rp_id=RP_ID, user_verification=UserVerificationRequirement.REQUIRED
    )
    data = {"challenge": bytes_to_base64url(options.challenge)}
    return {
        "challenge_id": save_challenge("passkey-login", data),
        "options": json.loads(webauthn.options_to_json(options)),
    }


def login(
    db: Session, ctx: Context, challenge_id: str, credential: dict[str, Any], remember: bool
) -> auth_service.LoginResult:
    data = take_challenge("passkey-login", challenge_id)
    try:
        credential_id = base64url_to_bytes(str(credential["id"]))
    except (KeyError, ValueError) as error:
        raise failed() from error
    passkey = db.scalar(
        select(Passkey).where(Passkey.credential_id == credential_id).with_for_update()
    )
    if data is None or passkey is None:
        raise failed()
    try:
        result = webauthn.verify_authentication_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(data["challenge"]),
            expected_rp_id=RP_ID,
            expected_origin=settings.frontend_url,
            credential_public_key=passkey.public_key,
            credential_current_sign_count=passkey.sign_count,  # a lower count means a cloned key
            require_user_verification=True,
        )
    except WebAuthnException as error:
        raise failed() from error
    passkey.sign_count = result.new_sign_count
    passkey.last_used_at = now()
    user = db.get_one(User, passkey.user_id)
    # The device (something you have) checked a finger, face or PIN: that is already two factors.
    return auth_service.finish_login(db, ctx, user, "passkey", remember, strong=True)


def list_for(db: Session, user_id: uuid.UUID) -> list[Passkey]:
    query = select(Passkey).where(Passkey.user_id == user_id).order_by(Passkey.created_at)
    return list(db.scalars(query))


def delete(db: Session, ctx: Context, user: User, passkey_id: uuid.UUID) -> None:
    passkey = db.get(Passkey, passkey_id)
    if passkey is None or passkey.user_id != user.id:
        raise not_found("Passkey")
    db.delete(passkey)
    audit_service.record(db, ctx, "passkey.removed", user.id, user.id, name=passkey.name)
    db.commit()
    ctx.send_mail(
        user.email, "A passkey was removed", f'"{passkey.name}" no longer opens your account.'
    )
