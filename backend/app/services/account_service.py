"""Changing the email address and deleting the account."""

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.context import Context
from app.core.errors import AppError
from app.core.store import rate_limit
from app.models import Membership, Organization, Role, User, UserRole
from app.services import audit_service, auth_service, token_service


def request_email_change(db: Session, ctx: Context, user: User, new_email: str) -> None:
    # A counter of its own. Shared with password reset, a thief could use it up and lock that.
    rate_limit("change-email", str(user.id), 5, 3600)
    # The caller sees the same reply, audit event and mail in both cases. Only the owner of the
    # other mailbox learns that the address already has an account.
    audit_service.record(db, ctx, "email.change_requested", user.id, user.id)
    if auth_service.find_user(db, new_email):
        ctx.send_mail(
            new_email,
            "Someone tried to use your email address",
            "Someone wanted to move their account to this address, but it already has an account. "
            "Nothing was changed.",
        )
    else:
        token = token_service.issue(
            db, "change_email", new_email, 60, user.id, {"old_email": user.email}
        )
        ctx.send_mail(
            new_email,
            "Confirm your new email address",
            "Use this link within 1 hour to finish the change.",
            ("Confirm new address", token_service.link("/confirm-email-change", token)),
        )
    db.commit()
    ctx.send_mail(
        user.email,
        "Your email address is about to change",
        f"A change to {new_email} was requested. If this was not you, reset your password now: "
        "that cancels the change.",
        ("Reset password", f"{settings.frontend_url}/forgot-password"),
    )


def confirm_email_change(db: Session, ctx: Context, token: str) -> None:
    row = token_service.redeem(db, "change_email", token)
    user = db.get_one(User, row.user_id)
    old = row.data["old_email"]
    if user.email != old or not user.is_active:
        raise token_service.bad_link()
    user.email = row.email
    try:
        db.flush()  # someone may have registered the address in the meantime
    except IntegrityError as error:
        db.rollback()
        raise AppError(409, "email_taken", "That address already has an account") from error
    token_service.discard(db, user.id)
    audit_service.record(db, ctx, "email.changed", user.id, user.id)
    db.commit()
    ctx.send_mail(old, "Your email address was changed", "Sign in with your new address from now.")


def delete_account(db: Session, ctx: Context, user: User) -> None:
    # The lock makes two admins who leave at the same moment wait for each other.
    role_id = db.scalar(select(Role.id).where(Role.name == "admin").with_for_update())
    admins = (
        select(User.id)
        .join(UserRole, UserRole.user_id == User.id)
        .where(UserRole.role_id == role_id, User.is_active)
    )
    admin_ids = set(db.scalars(admins))
    if admin_ids == {user.id}:
        raise AppError(
            409, "last_admin", "You are the only admin. Give someone else the role first"
        )

    owned = select(Membership.org_id).where(
        Membership.user_id == user.id, Membership.role == "owner"
    )
    # Locking the organizations stops a second owner from leaving at the same moment.
    for org in db.scalars(select(Organization).where(Organization.id.in_(owned)).with_for_update()):
        others = (
            select(func.count())
            .select_from(Membership)
            .where(Membership.org_id == org.id, Membership.user_id != user.id)
        )
        if db.scalar(others) == 0:
            db.delete(org)
        elif db.scalar(others.where(Membership.role == "owner")) == 0:
            raise AppError(
                409, "last_owner", f"You are the only owner of {org.name}. Choose a new owner first"
            )
    email, user_id = user.email, user.id
    db.delete(user)
    db.flush()
    audit_service.record(db, ctx, "account.deleted", None, user_id)
    db.commit()
    ctx.send_mail(email, "Your account was deleted", "Your account and its data are gone.")
