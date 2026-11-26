import httpx
import os
import time
from pathlib import Path


import jwt
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[2]

load_dotenv(BASE_DIR / ".env")

GITHUB_APP_ID = os.getenv("GITHUB_APP_ID")
PRIVATE_KEY_PATH = os.getenv("GITHUB_PRIVATE_KEY_PATH")
GITHUB_INSTALLATION_ID = os.getenv("GITHUB_INSTALLATION_ID")


def get_private_key_path():
    if not PRIVATE_KEY_PATH:
        raise ValueError("GITHUB_PRIVATE_KEY_PATH is missing")

    key_path = Path(PRIVATE_KEY_PATH)

    if not key_path.is_absolute():
        key_path = BASE_DIR / key_path

    return key_path


def validate_github_config():

    missing = []

    if not GITHUB_APP_ID:
        missing.append("GITHUB_APP_ID")

    if not PRIVATE_KEY_PATH:
        missing.append("GITHUB_PRIVATE_KEY_PATH")
    elif not get_private_key_path().is_file():
        missing.append("PRIVATE_KEY_FILE")

    return {
        "configured": len(missing) == 0,
        "missing": missing
    }


def generate_github_app_jwt():

    config = validate_github_config()

    if not config["configured"]:
        raise ValueError(f"GitHub configuration incomplete: {config['missing']}")

    private_key = get_private_key_path().read_text(encoding="utf-8")

    now = int(time.time())

    payload = {
        "iat": now - 60,
        "exp": now + 540,
        "iss": GITHUB_APP_ID
    }

    token = jwt.encode(
        payload,
        private_key,
        algorithm="RS256"
    )

    return token

def generate_installation_token():

    if not GITHUB_INSTALLATION_ID:
        raise ValueError("GITHUB_INSTALLATION_ID is missing")

    app_jwt = generate_github_app_jwt()

    url = (
        f"https://api.github.com/app/installations/"
        f"{GITHUB_INSTALLATION_ID}/access_tokens"
    )

    headers = {
        "Authorization": f"Bearer {app_jwt}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"
    }

    response = httpx.post(
        url,
        headers=headers,
        timeout=20.0
    )

    response.raise_for_status()

    token_data = response.json()

    return {
        "token": token_data["token"],
        "expires_at": token_data["expires_at"]
    }

def get_installed_repositories():

    token_data = generate_installation_token()
    installation_token = token_data["token"]

    url = "https://api.github.com/installation/repositories"

    headers = {
        "Authorization": f"Bearer {installation_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"
    }

    response = httpx.get(
        url,
        headers=headers,
        params={"per_page": 100},
        timeout=20.0
    )

    response.raise_for_status()

    repositories = response.json().get("repositories", [])

    return [
        {
            "name": repo["name"],
            "full_name": repo["full_name"],
            "private": repo["private"],
            "default_branch": repo["default_branch"]
        }
        for repo in repositories
    ]