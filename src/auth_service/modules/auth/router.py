from fastapi import APIRouter

auth_router = APIRouter()

@auth_router.post("/register")
async def register_with_uni_email():
    pass


@auth_router.post("/login")
async def login():
    pass


@auth_router.post("/verify/otp")
async def verify_otp():
    pass

@auth_router.post("/verify/magic-link")
async def verify_magic_link():
    pass


@auth_router.get("/resend")
async def resend_otp_or_link():
    pass

@auth_router.get("/google/url")
async def build_google_consent():
    pass

@auth_router.post("/google/callback")
async def callback():
    pass

@auth_router.post("/refresh")
async def refresh():
    pass

@auth_router.post("/logout")
async def logout():
    pass

@auth_router.post("/logout_all")
async def logout_all():
    pass

@auth_router.get("/sessions")
async def get_sessions():
    pass