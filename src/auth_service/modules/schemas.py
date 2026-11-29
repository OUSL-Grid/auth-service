from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal, Protocol

from fastapi import (
    Depends,
    File,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.core.database import get_db


# --------------------------------------------------------------------------- #
# Caller Context & Guards
# --------------------------------------------------------------------------- #
class Caller(BaseModel):
    user_id: uuid.UUID
    role: str = "student"

    @property
    def is_admin(self) -> bool:
        return self.role.lower() == "admin"

    @property
    def is_mod_or_admin(self) -> bool:
        return self.role.lower() in {"moderator", "admin"}


def _parse_uuid(value: str, field_name: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "TOKEN_INVALID", "message": f"Invalid {field_name}"},
        ) from exc


def get_current_caller(
    x_user_id: Annotated[str | None, Header(alias="X-User-Id")] = None,
    x_user_role: Annotated[str | None, Header(alias="X-User-Role")] = None,
) -> Caller:
    if not x_user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHENTICATED", "message": "Authentication required"},
        )
    return Caller(
        user_id=_parse_uuid(x_user_id, "X-User-Id"),
        role=(x_user_role or "student").lower(),
    )


def require_admin(caller: Annotated[Caller, Depends(get_current_caller)]) -> Caller:
    if not caller.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "FORBIDDEN", "message": "Admin role required"},
        )
    return caller


def err(
    http_status: int,
    code: str,
    message: str,
    details: list[dict[str, Any]] | None = None,
) -> HTTPException:
    payload: dict[str, Any] = {"code": code, "message": message}
    if details is not None:
        payload["details"] = details
    return HTTPException(status_code=http_status, detail=payload)


# --------------------------------------------------------------------------- #
# Auth & Session Schemas
# --------------------------------------------------------------------------- #
class RegisterIn(BaseModel):
    email: EmailStr
    display_name: str = Field(..., min_length=1, max_length=100)


class LoginIn(BaseModel):
    email: EmailStr


class ChallengeAcceptedOut(BaseModel):
    message: str
    expires_in: int = 600
    resend_after: int = 30


class VerifyOtpIn(BaseModel):
    email: EmailStr
    otp: str = Field(..., min_length=6, max_length=6)


class VerifyMagicLinkIn(BaseModel):
    token: str = Field(..., min_length=1)


class ResendIn(BaseModel):
    email: EmailStr


class AuthUserOut(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str
    role: str
    is_verified: bool = True
    profile_complete: bool = False


class AuthMeOut(AuthUserOut):
    status: str
    created_at: datetime


class TokenPairOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int = 900
    user: AuthUserOut | None = None


class RefreshTokenIn(BaseModel):
    refresh_token: str = Field(..., min_length=1)


class RefreshedTokensOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int = 900


class LogoutIn(BaseModel):
    refresh_token: str = Field(..., min_length=1)


class GoogleAuthUrlOut(BaseModel):
    url: str
    state: str


class GoogleCallbackIn(BaseModel):
    code: str = Field(..., min_length=1)
    state: str = Field(..., min_length=1)


class SessionItemOut(BaseModel):
    id: uuid.UUID
    device: str | None = None
    ip: str | None = None
    created_at: datetime
    last_used_at: datetime | None = None
    is_current: bool = False


class SessionsListOut(BaseModel):
    items: list[SessionItemOut]


class JwksOut(BaseModel):
    keys: list[dict[str, Any]]


# --------------------------------------------------------------------------- #
# User Profile & Admin Schemas
# --------------------------------------------------------------------------- #
class OwnProfileOut(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str
    avatar_url: str | None = None
    faculty: str | None = None
    bio: str | None = None
    role: str
    trust_score: float | None = None
    trust_count: int = 0
    credit_balance: int = 0
    created_at: datetime


class UpdateOwnProfileIn(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=100)
    faculty: str | None = Field(default=None, min_length=1, max_length=120)
    bio: str | None = Field(default=None, max_length=300)


class AvatarOut(BaseModel):
    avatar_url: str


class PublicUserProfileOut(BaseModel):
    id: uuid.UUID
    display_name: str
    avatar_url: str | None = None
    faculty: str | None = None
    is_verified: bool = True
    trust_score: float | None = None
    trust_count: int = 0
    bio: str | None = None
    member_since: datetime
    listings_count: int = 0
    completed_trades: int = 0


class FacultiesOut(BaseModel):
    items: list[str]


class AdminUserItemOut(BaseModel):
    id: uuid.UUID
    email: str
    display_name: str
    role: str
    status: str
    created_at: datetime
    last_login_at: datetime | None = None


class PaginatedAdminUsersOut(BaseModel):
    items: list[AdminUserItemOut]
    page: int
    page_size: int
    total: int
    has_next: bool


class UpdateUserRoleIn(BaseModel):
    role: Literal["student", "moderator", "admin"]


class UserRoleOut(BaseModel):
    id: uuid.UUID
    role: str


class SuspendUserIn(BaseModel):
    reason: str = Field(..., min_length=3, max_length=500)


class UserStatusOut(BaseModel):
    status: str
