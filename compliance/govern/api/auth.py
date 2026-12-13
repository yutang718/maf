from fastapi import APIRouter, Depends
from pydantic import BaseModel

from govern.models import User
from govern.security.auth import current_user

router = APIRouter()


class UserOut(BaseModel):
    id: int
    email: str
    name: str
    role: str


@router.get("/auth/me")
def me(user: User = Depends(current_user)) -> UserOut:
    return UserOut(id=user.id, email=user.email, name=user.name, role=user.role)
