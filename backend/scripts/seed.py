"""Prepare the built-in roles and, if asked, the first admin.

python -m scripts.seed
ADMIN_EMAIL=... ADMIN_PASSWORD=... python -m scripts.seed
"""

from sqlalchemy import select

from app.core.config import settings
from app.core.security import hash_password
from app.db.session import SessionLocal
from app.models import Role, User, UserRole
from app.services.admin_service import sync_system_roles


def main() -> None:
    email, password = settings.admin_email.strip().lower(), settings.admin_password
    with SessionLocal() as db:
        sync_system_roles(db)
        if not email:
            print("roles are ready; set ADMIN_EMAIL and ADMIN_PASSWORD to create an admin")
            return
        user = db.scalar(select(User).where(User.email == email))
        if user is None:
            if len(password) < 10:
                raise SystemExit("ADMIN_PASSWORD needs at least 10 characters")
            user = User(email=email, name="Admin", password_hash=hash_password(password))
            db.add(user)
            db.flush()
        role = db.scalars(select(Role).where(Role.name == "admin")).one()
        if db.get(UserRole, (user.id, role.id)) is None:
            db.add(UserRole(user_id=user.id, role_id=role.id))
        db.commit()
        print(f"{email} is an admin")


if __name__ == "__main__":
    main()
