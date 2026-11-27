import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from sqlalchemy.orm import DeclarativeBase

class Base(DeclarativeBase): ...

TZ = DateTime(timezone=True)


class UUIDPrimaryKeyMixin:
    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )


class Users(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(Text, unique=True)
    verified_domain: Mapped[str]
    role: Mapped[str] = mapped_column(default="student")
    trust_score: Mapped[float] = mapped_column(default=1.0)
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(
        TZ,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        TZ,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    # --- RELATIONSHIPS ---
    sessions: Mapped[list["UserSessions"]] = relationship(
        "UserSessions",
        back_populates="user",
        cascade="all, delete-orphan",
    )

    oauth_identities: Mapped[list["OAuthIdentity"]] = relationship(
        "OAuthIdentity",
        back_populates="user",
        cascade="all, delete-orphan",
    )

    otp_codes: Mapped[list["OTPCode"]] = relationship(
        "OTPCode",
        back_populates="user",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return f"<Users id={self.id} email={self.email}>"


class UserSessions(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "user_sessions"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    refresh_token_hash: Mapped[str] = mapped_column(Text, unique=True)
    issued_at: Mapped[datetime] = mapped_column(
        TZ,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )
    expires_at: Mapped[datetime] = mapped_column(TZ, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(TZ, default=None, nullable=True)
    user_agent: Mapped[str | None]
    ip_address: Mapped[str | None]

    # --- RELATIONSHIP ---
    user: Mapped["Users"] = relationship("Users", back_populates="sessions")

    def __repr__(self) -> str:
        return f"<UserSessions id={self.id} user_id={self.user_id}>"


class OAuthIdentity(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "oauth_identities"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    provider: Mapped[str]
    provider_user_id: Mapped[str]
    access_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        TZ,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    # --- RELATIONSHIP ---
    user: Mapped["Users"] = relationship("Users", back_populates="oauth_identities")

    __table_args__ = (
        UniqueConstraint("provider", "provider_user_id", name="uq_provider_user"),
    )

    def __repr__(self) -> str:
        return f"<OAuthIdentity id={self.id} provider={self.provider}>"


class OTPCode(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "otp_codes"

    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=True,
    )
    email: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    code_hash: Mapped[str] = mapped_column(Text, nullable=False)
    purpose: Mapped[str] = mapped_column(
        Text, nullable=False
    )  # e.g. "magic_link", "otp"
    expires_at: Mapped[datetime] = mapped_column(TZ, nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(
        TZ, default=None, nullable=True
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        TZ,
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )

    user: Mapped["Users | None"] = relationship("Users", back_populates="otp_codes")

    def __repr__(self) -> str:
        return f"Id: {self.id}, user_id: {self.user_id}, purpose: {self.purpose}"
