from datetime import date
from typing import Annotated, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    SecretStr,
    StringConstraints,
    field_validator,
    model_validator,
)

Username = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9._-]{1,64}$")]
BookingText = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)
]


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Username
    password: SecretStr

    @field_validator("password")
    @classmethod
    def limit_password_bytes(cls, password: SecretStr) -> SecretStr:
        # bcrypt has a 72-byte input limit, which is not a character limit.
        if not 1 <= len(password.get_secret_value().encode("utf-8")) <= 72:
            raise ValueError("Password must be 1 to 72 bytes.")
        return password


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class BookingRequestCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    equipment_name: BookingText
    purpose: BookingText
    start_date: date
    end_date: date

    @model_validator(mode="after")
    def confirm_date_order(self) -> Self:
        if self.end_date < self.start_date:
            raise ValueError("End date must be on or after start date.")
        return self


class BookingRequestResponse(BookingRequestCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
