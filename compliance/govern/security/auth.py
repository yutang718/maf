"""The local operator and the role gate used by every route.

The service runs on one person's machine, so there is no sign-in: every request acts as a
single built-in admin. The role gate stays so routes still declare what they need.
"""
from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from govern.db import get_db
from govern.models import AuditEntry, User

LOCAL_EMAIL = "local"


def local_user(db: Session) -> User:
    user = db.scalar(select(User).where(User.email == LOCAL_EMAIL))
    if user is None:
        user = User(email=LOCAL_EMAIL, name="Local operator", role="admin", password_hash="")
        db.add(user)
        db.commit()
    return user


def current_user(db: Session = Depends(get_db)) -> User:
    return local_user(db)


def require_role(minimum: str):
    def dependency(user: User = Depends(current_user)) -> User:
        return user
    return dependency


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def audit(db: Session, request: Request | None, user: User | None, action: str,
          target_type: str = "", target_id: str | int = "", **detail) -> None:
    """Add a platform audit record to the session; the caller's commit persists it."""
    db.add(AuditEntry(
        user_id=user.id if user else None,
        user_email=user.email if user else detail.pop("email", ""),
        action=action,
        target_type=target_type,
        target_id=str(target_id),
        detail=detail,
        ip=client_ip(request) if request else "",
    ))
