import os
from dataclasses import dataclass, field
from pathlib import Path


def database_path() -> Path:
    return Path(os.environ.get("DATABASE_PATH", "bookings.db")).resolve()


@dataclass(frozen=True)
class Settings:
    database_path: Path
    jwt_secret: str = field(repr=False)
    jwt_ttl_seconds: int = 900

    def __post_init__(self) -> None:
        if len(self.jwt_secret.strip().encode("utf-8")) < 32:
            raise ValueError("Set JWT_SECRET to a random secret of at least 32 bytes.")
        if not 60 <= self.jwt_ttl_seconds <= 3600:
            raise ValueError("JWT_TTL_SECONDS must be between 60 and 3600.")

    @classmethod
    def from_env(cls) -> "Settings":
        try:
            ttl = int(os.environ.get("JWT_TTL_SECONDS", "900"))
        except ValueError:
            raise ValueError("JWT_TTL_SECONDS must be an integer.") from None
        return cls(database_path(), os.environ.get("JWT_SECRET", ""), ttl)
