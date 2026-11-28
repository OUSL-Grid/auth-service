import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    and_,
    func,
    or_,
    select,
    update,
)
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.db.models import OTPCode, Users, UserSessions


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
            id=user_id or uuid.uuid4(),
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
        """Suspend (`active=False`) or reinstate (`active=True`) a user"""
        user = await self.get_by_id(user_id)
        if user is None:
            return None
        user.active = active
        user.updated_at = _utcnow()
        await self.db.flush()
        return user

    async def set_role(self, user_id: uuid.UUID, role: str) -> Users | None:
        """assign a new role"""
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

    async def update_trust_score(
        self, user_id: uuid.UUID, trust_score: float
    ) -> Users | None:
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

        total = int(
            (await self.db.scalar(select(func.count(Users.id)).where(where_clause)))
            or 0
        )

        stmt = (
            select(Users)
            .where(where_clause)
            .order_by(Users.created_at.desc(), Users.id.desc())
            .limit(page_size)
            .offset((page - 1) * page_size)
        )
        rows = await self.db.execute(stmt)
        return list(rows.scalars().all()), total


class SessionRepository:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def create_session(
        self,
        *,
        user_id: uuid.UUID,
        refresh_token_hash: str,
        expires_at: datetime,
        user_agent: str | None = None,
        ip_address: str | None = None,
        session_id: uuid.UUID | None = None,
    ) -> UserSessions:
        session = UserSessions(
            id=session_id or uuid.uuid4(),
            user_id=user_id,
            refresh_token_hash=refresh_token_hash,
            expires_at=expires_at,
            user_agent=user_agent,
            ip_address=ip_address,
        )
        self.db.add(session)
        return session

    async def get_by_id(self, session_id: uuid.UUID) -> UserSessions | None:
        return await self.db.get(UserSessions, session_id)

    async def get_by_refrest_token_hash(
        self, refresh_token_hash: str
    ) -> UserSessions | None:
        stmt = select(UserSessions).where(
            UserSessions.refresh_token_hash == refresh_token_hash
        )
        return await self.db.scalar(stmt)

    async def list_activate_sessions(
        self,
        user_id: uuid.UUID,
        *,
        now: datetime | None = None,
    ) -> list[UserSessions]:
        current = now or _utcnow()
        stmt = (
            select(UserSessions)
            .where(
                UserSessions.user_id == user_id,
                UserSessions.revoked_at.is_(None),
                UserSessions.expires_at > current,
            )
            .order_by(UserSessions.issued_at.desc(), UserSessions.id.desc())
        )
        rows = await self.db.execute(stmt)
        return list(rows.scalars().all())

    async def rotate_refresh_token(
        self,
        session: UserSessions,
        *,
        new_refresh_token_hash: str,
        new_expires_at: datetime,
    ) -> UserSessions:
        session.refresh_token_hash = new_refresh_token_hash
        session.expires_at = new_expires_at
        await self.db.flush()
        return session

    async def revoke_session(
        self,
        session_id: uuid.UUID,
        *,
        user_id: uuid.UUID | None = None,
        revoked_at: datetime | None = None,
    ) -> bool:
        ts = revoked_at or _utcnow()
        filters = [
            UserSessions.id == session_id,
            UserSessions.revoked_at.is_(None),
        ]
        if user_id is not None:
            filters.append(UserSessions.user_id == user_id)

        stmt = (
            update(UserSessions)
            .where(and_(*filters))
            .values(revoked_at=ts)
            .returning(UserSessions.id)
        )
        updated_id = await self.db.scalar(stmt)
        return updated_id is not None

    async def revoke_all_user_sessions(
        self,
        user_id: uuid.UUID,
        *,
        revoked_at: datetime | None = None,
    ) -> int:
        ts = revoked_at or _utcnow()
        stmt = (
            update(UserSessions)
            .where(
                UserSessions.user_id == user_id,
                UserSessions.revoked_at.is_(None),
            )
            .values(revoked_at=ts)
            .returning(UserSessions.id)
        )
        rows = await self.db.execute(stmt)
        return len(list(rows.scalars().all()))


class OTPRepository:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def create_code(
        self,
        *,
        email: str,
        code_hash: str,
        purpose: str,
        expires_at: datetime,
        user_id: uuid.UUID | None = None,
        code_id: uuid.UUID | None = None,
    ) -> OTPCode:
        record = OTPCode(
            id=code_id or uuid.uuid4(),
            user_id=user_id,
            email=_normalize_email(email),
            code_hash=code_hash,
            purpose=purpose,
            expires_at=expires_at,
        )
        self.db.add(record)
        await self.db.flush()
        return record

    async def get_latest_active_by_email(
        self,
        email: str,
        purpose: str,
    ) -> OTPCode | None:
        stmt = (
            select(OTPCode)
            .where(
                func.lower(OTPCode.email) == _normalize_email(email),
                OTPCode.purpose == purpose,
                OTPCode.consumed_at.is_(None),
            )
            .order_by(OTPCode.created_at.desc(), OTPCode.id.desc())
            .limit(1)
        )
        return await self.db.scalar(stmt)

    async def get_by_code_hash(
        self,
        code_hash: str,
        *,
        purpose: str | None = None,
    ) -> OTPCode | None:
        filters = [OTPCode.code_hash == code_hash]
        if purpose is not None:
            filters.append(OTPCode.purpose == purpose)
        stmt = (
            select(OTPCode)
            .where(and_(*filters))
            .order_by(OTPCode.created_at.desc())
            .limit(1)
        )
        return await self.db.scalar(stmt)

    async def get_last_sent_at(self, email: str, purpose: str) -> datetime | None:
        stmt = (
            select(OTPCode.created_at)
            .where(
                func.lower(OTPCode.email) == _normalize_email(email),
                OTPCode.purpose == purpose,
            )
            .order_by(OTPCode.created_at.desc())
            .limit(1)
        )
        return await self.db.scalar(stmt)

    async def increment_attemtps(self, otp_id: uuid.UUID) -> int:
        stmt = (
            update(OTPCode)
            .where(OTPCode.id == otp_id)
            .values(attempts=OTPCode.attempts + 1)
            .returning(OTPCode.attempts)
        )
        attempts = await self.db.scalar(stmt)
        return int(attempts or 0)

    async def mark_consumed(
        self,
        otp_id: uuid.UUID,
        *,
        user_id: uuid.UUID | None = None,
        consumed_at: datetime | None = None,
    ) -> None:
        values: dict[str, object] = {"consumed_at": consumed_at or _utcnow()}
        if user_id is not None:
            values["user_id"] = user_id
        stmt = update(OTPCode).where(OTPCode.id == otp_id).values(**values)
        await self.db.execute(stmt)

    async def invalidate_prior_codes(
        self,
        email: str,
        purpose: str,
        *,
        consumed_at: datetime | None = None,
    ) -> int:
        ts = consumed_at or _utcnow()
        stmt = (
            update(OTPCode)
            .where(
                func.lower(OTPCode.email) == _normalize_email(email),
                OTPCode.purpose == purpose,
                OTPCode.consumed_at.is_(None),
            )
            .values(consumed_at=ts)
            .returning(OTPCode.id)
        )
        rows = await self.db.execute(stmt)
        return len(list(rows.scalars().all()))
