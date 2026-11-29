from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.core import get_settings
from auth_service.core.exceptions import EnvVariableNotFound
from auth_service.db.conn import get_db_session


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Yield an AsyncSession for a FastAPI request and commit/rollback cleanly."""
    db_url = get_settings().secrets.async_db_url
    if db_url is None:
        raise EnvVariableNotFound("DB URL can't be empty")
    async with get_db_session(db_url) as session:
        yield session
