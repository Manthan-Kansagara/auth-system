"""Delete rows that no longer have a use. Run once a day: python -m scripts.cleanup"""

from datetime import timedelta

from sqlalchemy import delete, or_

from app.core.security import now
from app.db.session import SessionLocal
from app.models import Invitation, OneTimeToken, RefreshToken, UserSession


def main() -> None:
    month_ago = now() - timedelta(days=30)
    with SessionLocal() as db:
        for query in (
            # Refresh tokens of a live session stay until they expire: they detect theft.
            delete(RefreshToken).where(RefreshToken.expires_at < now()),
            delete(UserSession).where(
                or_(UserSession.expires_at < month_ago, UserSession.revoked_at < month_ago)
            ),
            delete(OneTimeToken).where(OneTimeToken.expires_at < now()),
            delete(Invitation).where(Invitation.expires_at < now()),
        ):
            db.execute(query)
        db.commit()


if __name__ == "__main__":
    main()
