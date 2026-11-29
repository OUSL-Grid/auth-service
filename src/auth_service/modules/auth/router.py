from __future__ import annotations

import uuid
from typing import Annotated, Any, Protocol

from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.core import get_db
from auth_service.modules.schemas import (
    AuthMeOut,
    Caller,
    ChallengeAcceptedOut,
    GoogleAuthUrlOut,
    GoogleCallbackIn,
    JwksOut,
    LoginIn,
    LogoutIn,
    RefreshedTokensOut,
    RefreshTokenIn,
    RegisterIn,
    ResendIn,
    SessionsListOut,
    TokenPairOut,
    VerifyMagicLinkIn,
    VerifyOtpIn,
    get_current_caller,
)

auth_router = APIRouter(prefix="/auth", tags=["auth"])


class AuthServiceProtocol(Protocol):
    async def register(self, *, email: str, display_name: str) -> dict[str, Any]: ...
    async def login(self, *, email: str) -> dict[str, Any]: ...
    async def verify_otp(
        self, *, email: str, otp: str, user_agent: str | None, ip_address: str | None
    ) -> dict[str, Any]: ...
    async def verify_magic_link(
        self, *, token: str, user_agent: str | None, ip_address: str | None
    ) -> dict[str, Any]: ...
    async def resend(self, *, email: str) -> dict[str, Any]: ...
    async def get_google_auth_url(self) -> dict[str, str]: ...
    async def handle_google_callback(
        self, *, code: str, state: str, user_agent: str | None, ip_address: str | None
    ) -> dict[str, Any]: ...
    async def refresh_tokens(
        self, *, refresh_token: str, user_agent: str | None, ip_address: str | None
    ) -> dict[str, Any]: ...
    async def logout(self, *, user_id: uuid.UUID, refresh_token: str) -> None: ...
    async def logout_all(self, *, user_id: uuid.UUID) -> None: ...
    async def list_sessions(
        self, *, user_id: uuid.UUID, current_session_id: uuid.UUID | None
    ) -> dict[str, Any]: ...
    async def revoke_session(
        self, *, user_id: uuid.UUID, session_id: uuid.UUID
    ) -> None: ...
    async def get_me(self, *, user_id: uuid.UUID) -> dict[str, Any]: ...
    async def get_jwks(self) -> dict[str, Any]: ...


def get_auth_service(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> AuthServiceProtocol:
    raise NotImplementedError("Bind AuthService in your DI container")


def _client_ip(request: Request) -> str | None:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else None


def _optional_uuid(val: str | None) -> uuid.UUID | None:
    if not val:
        return None
    try:
        return uuid.UUID(val)
    except ValueError:
        return None


@auth_router.post(
    "/register",
    response_model=ChallengeAcceptedOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def auth_register(
    payload: RegisterIn,
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> ChallengeAcceptedOut:
    """AUTH-01: Register university email or trigger passwordless login without enumeration."""
    return ChallengeAcceptedOut(
        **(
            await service.register(
                email=payload.email, display_name=payload.display_name
            )
        )
    )


@auth_router.post(
    "/login",
    response_model=ChallengeAcceptedOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def auth_login(
    payload: LoginIn,
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> ChallengeAcceptedOut:
    """AUTH-02: Send magic link and 6-digit OTP for passwordless login."""
    return ChallengeAcceptedOut(**(await service.login(email=payload.email)))


@auth_router.post("/verify/otp", response_model=TokenPairOut)
async def auth_verify_otp(
    payload: VerifyOtpIn,
    request: Request,
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> TokenPairOut:
    """AUTH-03: Verify 6-digit OTP and issue access + refresh tokens."""
    data = await service.verify_otp(
        email=payload.email,
        otp=payload.otp,
        user_agent=request.headers.get("user-agent"),
        ip_address=_client_ip(request),
    )
    return TokenPairOut(**data)


@auth_router.post("/verify/magic-link", response_model=TokenPairOut)
async def auth_verify_magic_link(
    payload: VerifyMagicLinkIn,
    request: Request,
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> TokenPairOut:
    """AUTH-04: Verify single-use magic-link token and issue access + refresh tokens."""
    data = await service.verify_magic_link(
        token=payload.token,
        user_agent=request.headers.get("user-agent"),
        ip_address=_client_ip(request),
    )
    return TokenPairOut(**data)


@auth_router.post(
    "/resend",
    response_model=ChallengeAcceptedOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def auth_resend(
    payload: ResendIn,
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> ChallengeAcceptedOut:
    """AUTH-05: Resend OTP / magic link enforcing 30s cooldown."""
    return ChallengeAcceptedOut(**(await service.resend(email=payload.email)))


@auth_router.get("/google/url", response_model=GoogleAuthUrlOut)
async def auth_google_url(
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> GoogleAuthUrlOut:
    """AUTH-06: Generate Google Workspace OAuth consent URL with state & PKCE."""
    return GoogleAuthUrlOut(**(await service.get_google_auth_url()))


@auth_router.post("/google/callback", response_model=TokenPairOut)
async def auth_google_callback(
    payload: GoogleCallbackIn,
    request: Request,
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> TokenPairOut:
    """AUTH-07: Exchange Google OAuth code, verify domain, link/create user, and issue tokens."""
    data = await service.handle_google_callback(
        code=payload.code,
        state=payload.state,
        user_agent=request.headers.get("user-agent"),
        ip_address=_client_ip(request),
    )
    return TokenPairOut(**data)


@auth_router.post("/refresh", response_model=RefreshedTokensOut)
async def auth_refresh(
    payload: RefreshTokenIn,
    request: Request,
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> RefreshedTokensOut:
    """AUTH-08: Rotate refresh token with reuse/theft detection."""
    data = await service.refresh_tokens(
        refresh_token=payload.refresh_token,
        user_agent=request.headers.get("user-agent"),
        ip_address=_client_ip(request),
    )
    return RefreshedTokensOut(**data)


@auth_router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def auth_logout(
    payload: LogoutIn,
    caller: Annotated[Caller, Depends(get_current_caller)],
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> Response:
    """AUTH-09: Revoke current session refresh token."""
    await service.logout(user_id=caller.user_id, refresh_token=payload.refresh_token)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@auth_router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
async def auth_logout_all(
    caller: Annotated[Caller, Depends(get_current_caller)],
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> Response:
    """AUTH-10: Revoke every active session for the current user."""
    await service.logout_all(user_id=caller.user_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@auth_router.get("/sessions", response_model=SessionsListOut)
async def auth_sessions(
    caller: Annotated[Caller, Depends(get_current_caller)],
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
    x_session_id: Annotated[str | None, Header(alias="X-Session-Id")] = None,
) -> SessionsListOut:
    """AUTH-11: List active sessions for the current user."""
    data = await service.list_sessions(
        user_id=caller.user_id,
        current_session_id=_optional_uuid(x_session_id),
    )
    return SessionsListOut(**data)


@auth_router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def auth_revoke_session(
    session_id: uuid.UUID,
    caller: Annotated[Caller, Depends(get_current_caller)],
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> Response:
    """AUTH-12: Revoke a single session owned by the current user."""
    await service.revoke_session(user_id=caller.user_id, session_id=session_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@auth_router.get("/me", response_model=AuthMeOut)
async def auth_me(
    caller: Annotated[Caller, Depends(get_current_caller)],
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> AuthMeOut:
    """AUTH-13: Return authenticated user's account state on app load."""
    return AuthMeOut(**(await service.get_me(user_id=caller.user_id)))


@auth_router.get("/.well-known/jwks.json", response_model=JwksOut)
async def auth_jwks(
    service: Annotated[AuthServiceProtocol, Depends(get_auth_service)],
) -> JwksOut:
    """AUTH-14: Publish RS256 public keys for JWT verification."""
    return JwksOut(**(await service.get_jwks()))
