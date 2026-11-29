from __future__ import annotations

import math
import uuid
from typing import Annotated, Any, Literal, Protocol

from fastapi import APIRouter, Depends, File, Query, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.core import get_db
from auth_service.modules.schemas import (
    AdminUserItemOut,
    AvatarOut,
    Caller,
    FacultiesOut,
    OwnProfileOut,
    PaginatedAdminUsersOut,
    PublicUserProfileOut,
    SuspendUserIn,
    UpdateOwnProfileIn,
    UpdateUserRoleIn,
    UserRoleOut,
    UserStatusOut,
    err,
    get_current_caller,
    require_admin,
)

users_router = APIRouter(tags=["users"])

MAX_AVATAR_BYTES = 2 * 1024 * 1024
ALLOWED_AVATAR_TYPES = {"image/jpeg", "image/png", "image/webp"}

DEFAULT_FACULTIES = [
    "Engineering Technology",
    "Natural Sciences",
    "Humanities & Social Sciences",
    "Health Sciences",
    "Management Studies",
]


class UserServiceProtocol(Protocol):
    async def get_own_profile(self, *, user_id: uuid.UUID) -> dict[str, Any]: ...
    async def update_own_profile(
        self,
        *,
        user_id: uuid.UUID,
        display_name: str | None,
        faculty: str | None,
        bio: str | None,
    ) -> dict[str, Any]: ...
    async def upload_avatar(
        self, *, user_id: uuid.UUID, content_type: str, content: bytes
    ) -> dict[str, str]: ...
    async def get_public_profile(
        self, *, target_user_id: uuid.UUID
    ) -> dict[str, Any]: ...
    async def list_faculties(self) -> list[str]: ...
    async def admin_list_users(
        self,
        *,
        q: str | None,
        role: str | None,
        user_status: str | None,
        page: int,
        page_size: int,
    ) -> tuple[list[dict[str, Any]], int]: ...
    async def admin_update_role(
        self, *, actor_id: uuid.UUID, target_user_id: uuid.UUID, role: str
    ) -> dict[str, Any]: ...
    async def admin_suspend_user(
        self, *, actor_id: uuid.UUID, target_user_id: uuid.UUID, reason: str
    ) -> dict[str, str]: ...
    async def admin_reinstate_user(
        self, *, actor_id: uuid.UUID, target_user_id: uuid.UUID
    ) -> dict[str, str]: ...


def get_user_service(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> UserServiceProtocol:
    raise NotImplementedError("Bind UserService in your DI container")


# --- Student Profile & Faculties (USER-01..USER-05) ---


@users_router.get("/users/me", response_model=OwnProfileOut)
async def get_my_profile(
    caller: Annotated[Caller, Depends(get_current_caller)],
    service: Annotated[UserServiceProtocol, Depends(get_user_service)],
) -> OwnProfileOut:
    """USER-01: Fetch authenticated user's full profile."""
    return OwnProfileOut(**(await service.get_own_profile(user_id=caller.user_id)))


@users_router.patch("/users/me", response_model=OwnProfileOut)
async def patch_my_profile(
    payload: UpdateOwnProfileIn,
    caller: Annotated[Caller, Depends(get_current_caller)],
    service: Annotated[UserServiceProtocol, Depends(get_user_service)],
) -> OwnProfileOut:
    """USER-02: Partially update profile fields."""
    data = await service.update_own_profile(
        user_id=caller.user_id,
        display_name=payload.display_name,
        faculty=payload.faculty,
        bio=payload.bio,
    )
    return OwnProfileOut(**data)


@users_router.post("/users/me/avatar", response_model=AvatarOut)
async def upload_my_avatar(
    caller: Annotated[Caller, Depends(get_current_caller)],
    service: Annotated[UserServiceProtocol, Depends(get_user_service)],
    file: Annotated[UploadFile, File(...)],
) -> AvatarOut:
    """USER-03: Upload avatar image (JPEG/PNG/WebP, <= 2 MB) to MinIO."""
    content_type = (file.content_type or "").lower()
    if content_type not in ALLOWED_AVATAR_TYPES:
        raise err(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            "UNSUPPORTED_MEDIA_TYPE",
            "Only JPEG, PNG, and WebP images are supported",
        )
    content = await file.read()
    if len(content) <= 0 or len(content) > MAX_AVATAR_BYTES:
        raise err(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            "FILE_TOO_LARGE",
            f"Avatar size must be between 1 byte and {MAX_AVATAR_BYTES} bytes",
        )
    result = await service.upload_avatar(
        user_id=caller.user_id,
        content_type=content_type,
        content=content,
    )
    return AvatarOut(**result)


@users_router.get("/users/{user_id}", response_model=PublicUserProfileOut)
async def get_user_public_profile(
    user_id: uuid.UUID,
    _caller: Annotated[Caller, Depends(get_current_caller)],
    service: Annotated[UserServiceProtocol, Depends(get_user_service)],
) -> PublicUserProfileOut:
    """USER-04: Public profile of another student (no email exposed)."""
    return PublicUserProfileOut(
        **(await service.get_public_profile(target_user_id=user_id))
    )


@users_router.get("/users/faculties", response_model=FacultiesOut)
async def list_faculties(
    service: Annotated[UserServiceProtocol, Depends(get_user_service)],
) -> FacultiesOut:
    """USER-05: List university faculties for profile dropdowns."""
    items = await service.list_faculties()
    return FacultiesOut(items=items or DEFAULT_FACULTIES)


# --- Admin User Management (AUTH-A1..AUTH-A4) ---


@users_router.get("/admin/users", response_model=PaginatedAdminUsersOut)
async def admin_list_users(
    _admin: Annotated[Caller, Depends(require_admin)],
    service: Annotated[UserServiceProtocol, Depends(get_user_service)],
    q: Annotated[str | None, Query(max_length=120)] = None,
    role: Annotated[Literal["student", "moderator", "admin"] | None, Query()] = None,
    user_status: Annotated[
        Literal["active", "pending_verification", "suspended"] | None,
        Query(alias="status"),
    ] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=50)] = 20,
) -> PaginatedAdminUsersOut:
    """AUTH-A1: Search and paginate users for admin management."""
    rows, total = await service.admin_list_users(
        q=q,
        role=role,
        user_status=user_status,
        page=page,
        page_size=page_size,
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    return PaginatedAdminUsersOut(
        items=[AdminUserItemOut(**r) for r in rows],
        page=page,
        page_size=page_size,
        total=total,
        has_next=page < total_pages,
    )


@users_router.patch("/admin/users/{user_id}/role", response_model=UserRoleOut)
async def admin_update_user_role(
    user_id: uuid.UUID,
    payload: UpdateUserRoleIn,
    admin: Annotated[Caller, Depends(require_admin)],
    service: Annotated[UserServiceProtocol, Depends(get_user_service)],
) -> UserRoleOut:
    """AUTH-A2: Assign user role, audit, and revoke sessions."""
    result = await service.admin_update_role(
        actor_id=admin.user_id,
        target_user_id=user_id,
        role=payload.role,
    )
    return UserRoleOut(**result)


@users_router.post("/admin/users/{user_id}/suspend", response_model=UserStatusOut)
async def admin_suspend_user(
    user_id: uuid.UUID,
    payload: SuspendUserIn,
    admin: Annotated[Caller, Depends(require_admin)],
    service: Annotated[UserServiceProtocol, Depends(get_user_service)],
) -> UserStatusOut:
    """AUTH-A3: Suspend account, revoke sessions, and emit user.suspended."""
    result = await service.admin_suspend_user(
        actor_id=admin.user_id,
        target_user_id=user_id,
        reason=payload.reason,
    )
    return UserStatusOut(**result)


@users_router.post("/admin/users/{user_id}/reinstate", response_model=UserStatusOut)
async def admin_reinstate_user(
    user_id: uuid.UUID,
    admin: Annotated[Caller, Depends(require_admin)],
    service: Annotated[UserServiceProtocol, Depends(get_user_service)],
) -> UserStatusOut:
    """AUTH-A4: Reinstate a suspended user account."""
    result = await service.admin_reinstate_user(
        actor_id=admin.user_id,
        target_user_id=user_id,
    )
    return UserStatusOut(**result)
