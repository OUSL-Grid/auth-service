from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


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
