from fastapi import APIRouter

from app.core.github_auth import validate_github_config

router = APIRouter(
    prefix="/api/github",
    tags=["GitHub Integration"]
)


@router.get("/config-status")
def github_config_status():

    return validate_github_config()