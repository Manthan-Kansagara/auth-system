from typing import Any
from uuid import UUID

from fastapi import APIRouter

from app.api.deps import Ctx, Db, Me, RecentLogin
from app.core.config import settings
from app.core.errors import not_found
from app.models import UserSession
from app.schemas.auth import (
    AuditOut,
    BackupCodesOut,
    ChangePasswordIn,
    CodeIn,
    EmailIn,
    MeOut,
    PasskeyIn,
    PasskeyOptionsOut,
    PasskeyOut,
    ProfileIn,
    ProveIn,
    SecurityOut,
    SessionOut,
    TotpSetupOut,
)
from app.services import (
    account_service,
    admin_service,
    audit_service,
    auth_service,
    mfa_service,
    oauth_service,
    passkey_service,
    session_service,
)

router = APIRouter(prefix="/me", tags=["my account"])


@router.get("")
def me(me: Me, db: Db) -> MeOut:
    return MeOut(
        id=me.user.id,
        email=me.user.email,
        name=me.user.name,
        created_at=me.user.created_at,
        has_password=me.user.password_hash is not None,
        totp_enabled=me.user.totp_enabled,
        session_mfa=me.session.mfa,
        admin_needs_mfa=settings.admin_requires_mfa and not me.session.mfa,
        permissions=sorted(admin_service.permissions_of(db, me.user.id)),
    )


@router.patch("", status_code=204)
def update_profile(body: ProfileIn, me: Me, db: Db) -> None:
    me.user.name = body.name
    db.commit()


@router.delete("", status_code=204, dependencies=[RecentLogin])
def delete_account(me: Me, db: Db, ctx: Ctx) -> None:
    account_service.delete_account(db, ctx, me.user)


@router.post("/prove", status_code=204)
def prove_again(body: ProveIn, me: Me, db: Db, ctx: Ctx) -> None:
    auth_service.prove_again(db, ctx, me.user, me.session, body.secret)


@router.post("/password", status_code=204)
def change_password(body: ChangePasswordIn, me: Me, db: Db, ctx: Ctx) -> None:
    auth_service.change_password(
        db, ctx, me.user, me.session, body.current_password, body.new_password
    )


@router.post("/email", status_code=202, dependencies=[RecentLogin])
def change_email(body: EmailIn, me: Me, db: Db, ctx: Ctx) -> None:
    account_service.request_email_change(db, ctx, me.user, body.email)


@router.get("/activity", response_model=list[AuditOut])
def activity(me: Me, db: Db) -> Any:
    return audit_service.search(db, user_id=me.user.id, limit=30)


# --- sessions ----------------------------------------------------------------


@router.get("/sessions")
def sessions(me: Me, db: Db) -> list[SessionOut]:
    return [
        SessionOut(
            id=s.id,
            method=s.method,
            mfa=s.mfa,
            ip=s.ip,
            user_agent=s.user_agent,
            created_at=s.created_at,
            last_used_at=s.last_used_at,
            current=s.id == me.session.id,
        )
        for s in session_service.active(db, me.user.id)
    ]


@router.delete("/sessions/{session_id}", status_code=204)
def end_session(session_id: UUID, me: Me, db: Db, ctx: Ctx) -> None:
    session = db.get(UserSession, session_id)
    if session is None or session.user_id != me.user.id:
        raise not_found("Session")
    session_service.revoke(db, session, "signed out from another device")
    audit_service.record(db, ctx, "session.revoked", me.user.id, me.user.id)
    db.commit()


@router.post("/sessions/end-others", status_code=204)
def end_other_sessions(me: Me, db: Db, ctx: Ctx) -> None:
    session_service.revoke_all(db, me.user.id, "signed out everywhere", keep=me.session.id)
    audit_service.record(db, ctx, "session.revoked_others", me.user.id, me.user.id)
    db.commit()


# --- two-step verification, passkeys, linked accounts --------------------------


@router.get("/security")
def security(me: Me, db: Db) -> SecurityOut:
    return SecurityOut(
        backup_codes_left=mfa_service.backup_codes_left(db, me.user.id),
        passkeys=passkey_service.list_for(db, me.user.id),
        identities=oauth_service.list_for(db, me.user.id),
    )


@router.post("/totp/setup", dependencies=[RecentLogin])
def totp_setup(me: Me, db: Db) -> TotpSetupOut:
    return TotpSetupOut(**mfa_service.start_setup(db, me.user))


@router.post("/totp/enable", dependencies=[RecentLogin])
def totp_enable(body: CodeIn, me: Me, db: Db, ctx: Ctx) -> BackupCodesOut:
    return BackupCodesOut(codes=mfa_service.enable(db, ctx, me.user, me.session, body.code))


# These two need a fresh code, which is already a proof. RecentLogin would ask for another one.
@router.post("/totp/disable", status_code=204)
def totp_disable(body: CodeIn, me: Me, db: Db, ctx: Ctx) -> None:
    mfa_service.disable(db, ctx, me.user, body.code)


@router.post("/totp/backup-codes")
def new_backup_codes(body: CodeIn, me: Me, db: Db, ctx: Ctx) -> BackupCodesOut:
    codes = mfa_service.regenerate_backup_codes(db, ctx, me.user, body.code)
    return BackupCodesOut(codes=codes)


@router.post("/passkeys/options", response_model=PasskeyOptionsOut, dependencies=[RecentLogin])
def passkey_options(me: Me, db: Db) -> Any:
    return passkey_service.registration_options(db, me.user)


@router.post("/passkeys", status_code=201, response_model=PasskeyOut, dependencies=[RecentLogin])
def add_passkey(body: PasskeyIn, me: Me, db: Db, ctx: Ctx) -> Any:
    return passkey_service.register(db, ctx, me.user, body.challenge_id, body.credential, body.name)


@router.delete("/passkeys/{passkey_id}", status_code=204, dependencies=[RecentLogin])
def delete_passkey(passkey_id: UUID, me: Me, db: Db, ctx: Ctx) -> None:
    passkey_service.delete(db, ctx, me.user, passkey_id)


@router.delete("/identities/{identity_id}", status_code=204, dependencies=[RecentLogin])
def unlink_identity(identity_id: UUID, me: Me, db: Db, ctx: Ctx) -> None:
    oauth_service.unlink(db, ctx, me.user, identity_id)
