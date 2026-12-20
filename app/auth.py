from datetime import UTC, datetime, timedelta

import bcrypt
import jwt

from app.settings import Settings

ALGORITHM = "HS256"
# Keep tokens issued for the previous data store out of this one.
ISSUER = "secure-pipeline-lab:equipment-booking"


def hash_password(password: bytes) -> str:
    return bcrypt.hashpw(password, bcrypt.gensalt(rounds=12)).decode("ascii")


def password_matches(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))


def issue_token(user_id: int, settings: Settings) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": str(user_id),
            "iss": ISSUER,
            "iat": now,
            "exp": now + timedelta(seconds=settings.jwt_ttl_seconds),
        },
        settings.jwt_secret,
        algorithm=ALGORITHM,
    )


def token_user_id(token: str, settings: Settings) -> int:
    # Keep the algorithm fixed and reject tokens that omit expiration.
    claims = jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[ALGORITHM],
        issuer=ISSUER,
        options={"require": ["sub", "iss", "iat", "exp"]},
    )
    subject = claims["sub"]
    if not subject.isascii() or not subject.isdecimal() or len(subject) > 19:
        raise jwt.InvalidTokenError("Invalid subject.")
    user_id = int(subject)
    if not 0 < user_id < 2**63:
        raise jwt.InvalidTokenError("Invalid subject.")
    return user_id
