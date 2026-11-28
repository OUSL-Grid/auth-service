

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    and_,
    func,
    or_,
    select,
)
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.db.models import Users


def _normalize_email(email: str) -> str:
    return email.strip().lower()

def _utcnow() -> datetime:
    return datetime.now(UTC)

class UserRepository:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_by_id(self, user_id: uuid.UUID) -> Users | None:
        return await self.db.get(Users, user_id)

    async def get_by_email(self, email: str) -> Users | None:
        normalized = _normalize_email(email)
        stmt = select(Users).where(func.lower(Users.email) == normalized)
        return await self.db.scalar(stmt)

    async def create_user(
        self,
        *,
        email: str,
        verified_domain: str,
        role: str = "student",
        trust_score: float = 1.0,
        active: bool = True,
        user_id: uuid.UUID | None = None,
    ) -> Users:
        user = Users(
            id = user_id or uuid.uuid4(),
            email=_normalize_email(email),
            verified_domain=verified_domain.strip().lower(),
            role=role,
            trust_score=trust_score,
            active=active,
        )
        self.db.add(user)
        await self.db.flush()
        return user

    async def set_active_status(self, user_id: uuid.UUID, active: bool) -> Users | None:
        """ Suspend (`active=False`) or reinstate (`active=True`) a user """
        user = await self.get_by_id(user_id)
        if user is None:
            return None
        user.active = active
        user.updated_at = _utcnow()
        await self.db.flush()
        return user

    async def set_role(self, user_id: uuid.UUID, role: str) -> Users | None:
        """ assign a new role """
        user = await self.get_by_id(user_id)
        if user is None:
            return None
        user.role = role
        user.updated_at = _utcnow()
        await self.db.flush()
        return user

    async def count_by_role(self, role: str, *, only_active: bool = False) -> int:
        filters = [Users.role == role]
        if only_active:
            filters.append(Users.active.is_(True))
        stmt = select(func.count(Users.id)).where(and_(*filters))
        return int((await self.db.scalar(stmt)) or 0)

    async def update_trust_score(self, user_id: uuid.UUID, trust_score: float) -> Users | None:
        user = await self.get_by_id(user_id)
        if user is None:
            return None
        user.trust_score = trust_score
        user.updated_at = _utcnow()
        await self.db.flush()
        return user

    async def list_admin_users(
        self,
        *,
        q: str | None = None,
        role: str | None = None,
        active: bool | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> tuple[list[Users], int]:
        """Paginated user search/filter for `AUTH-A1` (`GET /admin/users`)."""
        filters = []
        if q and q.strip():
            pattern = f"%{q.strip().lower()}%"
            filters.append(
                or_(
                    func.lower(Users.email).like(pattern),
                    func.lower(Users.verified_domain).like(pattern),
                )
            )
        if role:
            filters.append(Users.role == role)
        if active is not None:
            filters.append(Users.active.is_(active))

        where_clause = and_(*filters) if filters else True

        total = int((await self.db.scalar(select(func.count(Users.id)).where(where_clause))) or 0)

        stmt = (
            select(Users)
            .where(where_clause)
            .order_by(Users.created_at.desc(), Users.id.desc())
            .limit(page_size)
            .offset((page - 1) * page_size)
        )
        rows = await self.db.execute(stmt)
        return list(rows.scalars().all()), total


