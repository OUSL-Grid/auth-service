from fastapi import FastAPI

from auth_service.modules.auth.router import auth_router
from auth_service.modules.users.router import user_router

app = FastAPI()

app.include_router(router=auth_router, prefix="/api/v1/auth")
app.include_router(router=user_router, prefix="/api/v1/user")