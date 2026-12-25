import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.context import Context
from app.models import AuditLog, User


def record(
    db: Session,
    ctx: Context,
    action: str,
    actor_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    org_id: uuid.UUID | None = None,
    **detail: Any,
) -> None:
    """Add an event. It is saved by the same commit as the change it describes."""
    db.add(
        AuditLog(
            action=action,
            actor_id=actor_id,
            target_id=target_id,
            org_id=org_id,
            ip=ctx.ip,
            user_agent=ctx.user_agent,
            detail=detail,
        )
    )


def search(
    db: Session,
    *,
    user_id: uuid.UUID | None = None,
    org_id: uuid.UUID | None = None,
    action: str = "",
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    query = (
        select(AuditLog, User.email)
        .outerjoin(User, User.id == AuditLog.actor_id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id)
        .limit(limit)
        .offset(offset)
    )
    if user_id:
        query = query.where((AuditLog.actor_id == user_id) | (AuditLog.target_id == user_id))
    if org_id:
        query = query.where(AuditLog.org_id == org_id)
    if action:
        query = query.where(AuditLog.action.startswith(action, autoescape=True))

    # In their own feed, people must not learn from where an administrator works.
    def hidden(log: AuditLog) -> bool:
        return user_id is not None and log.actor_id is not None and log.actor_id != user_id

    return [
        {
            "id": log.id,
            "created_at": log.created_at,
            "action": log.action,
            "actor_email": "an administrator" if hidden(log) else email,
            "target_id": log.target_id,
            "ip": "" if hidden(log) else log.ip,
            "user_agent": "" if hidden(log) else log.user_agent,
            "detail": log.detail,
        }
        for log, email in db.execute(query)
    ]
