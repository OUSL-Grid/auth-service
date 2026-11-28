from fastapi import APIRouter

user_router = APIRouter()

@user_router.get("/me")
async def get_own_profile():
    pass


@user_router.patch("/me")
async def update_own_profile():
    pass


@user_router.post("/me/avatar")
async def update_avatar():
    pass

@user_router.get("/{user_id}")
async def get_user_summary():
    pass


@user_router.get("/faculties")
async def get_list_of_faculties():
    pass


