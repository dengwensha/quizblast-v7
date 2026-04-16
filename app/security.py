import os
import bcrypt
from itsdangerous import URLSafeSerializer, BadSignature

ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH", "")
SECRET_KEY = os.getenv("SECRET_KEY", "change-me")
ADMIN_COOKIE_NAME = "quizblast_admin_session"

serializer = URLSafeSerializer(SECRET_KEY, salt="admin-session")


def verify_admin_credentials(username: str, password: str) -> bool:
    if username != ADMIN_USERNAME:
        return False

    if not ADMIN_PASSWORD_HASH:
        return False

    try:
        return bcrypt.checkpw(
            password.encode("utf-8"),
            ADMIN_PASSWORD_HASH.encode("utf-8")
        )
    except Exception:
        return False


def create_admin_cookie_value(username: str) -> str:
    return serializer.dumps({"username": username, "role": "admin"})


def read_admin_cookie_value(cookie_value: str):
    try:
        return serializer.loads(cookie_value)
    except BadSignature:
        return None
