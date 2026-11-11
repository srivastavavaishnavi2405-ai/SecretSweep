
import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[2]

load_dotenv(BASE_DIR / ".env")

GITHUB_APP_ID = os.getenv("GITHUB_APP_ID")

PRIVATE_KEY_PATH = os.getenv("GITHUB_PRIVATE_KEY_PATH")


def validate_github_config():

    missing = []

    if not GITHUB_APP_ID:
        missing.append("GITHUB_APP_ID")

    if not PRIVATE_KEY_PATH:
        missing.append("GITHUB_PRIVATE_KEY_PATH")
    else:
        key_path = Path(PRIVATE_KEY_PATH)

        if not key_path.is_absolute():
            key_path = BASE_DIR / key_path

        if not key_path.is_file():
            missing.append("PRIVATE_KEY_FILE")

    return {
        "configured": len(missing) == 0,
        "missing": missing
    }
