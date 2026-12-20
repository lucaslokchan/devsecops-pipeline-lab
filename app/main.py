import secrets
from collections.abc import Iterator
from contextlib import asynccontextmanager
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, HTTPException, Path, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import hash_password, issue_token, password_matches, token_user_id
from app.db import Base, BookingRequest, User, create_database_engine
from app.schemas import (
    BookingRequestCreate,
    BookingRequestResponse,
    LoginRequest,
    TokenResponse,
)
from app.settings import Settings


def unauthorized() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail="Invalid or missing credentials.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    config = settings if settings is not None else Settings.from_env()
    engine = create_database_engine(config.database_path)
    # Unknown usernames still take a bcrypt check. Never use a real user's hash.
    dummy_hash = hash_password(secrets.token_bytes(32))
    bearer = HTTPBearer(auto_error=False)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        try:
            Base.metadata.create_all(engine)
            yield
        finally:
            engine.dispose()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(
        _: Request, error: RequestValidationError
    ) -> JSONResponse:
        # FastAPI's default validation response includes the raw submitted input.
        details = [
            {"loc": item["loc"], "type": item["type"], "msg": item["msg"]}
            for item in error.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": details})

    def get_session() -> Iterator[Session]:
        with Session(engine) as session:
            yield session

    DbSession = Annotated[Session, Depends(get_session)]

    def current_user(
        session: DbSession,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> User:
        if credentials is None:
            raise unauthorized()
        try:
            user_id = token_user_id(credentials.credentials, config)
        except jwt.InvalidTokenError:
            raise unauthorized() from None
        user = session.get(User, user_id)
        if user is None:
            raise unauthorized()
        return user

    CurrentUser = Annotated[User, Depends(current_user)]

    @app.post("/login")
    def login(
        payload: LoginRequest, session: DbSession, response: Response
    ) -> TokenResponse:
        user = session.scalar(select(User).where(User.username == payload.username))
        stored_hash = user.password_hash if user is not None else dummy_hash
        matches = password_matches(payload.password.get_secret_value(), stored_hash)
        if not matches or user is None:
            raise unauthorized()
        response.headers["Cache-Control"] = "no-store"
        return TokenResponse(access_token=issue_token(user.id, config))

    @app.post("/booking-requests", status_code=201)
    def create_booking_request(
        payload: BookingRequestCreate, user: CurrentUser, session: DbSession
    ) -> BookingRequestResponse:
        booking = BookingRequest(**payload.model_dump(), owner_id=user.id)
        session.add(booking)
        session.flush()
        result = BookingRequestResponse.model_validate(booking)
        session.commit()
        return result

    @app.get("/booking-requests/{request_id}")
    def get_booking_request(
        request_id: Annotated[int, Path(ge=1, le=2**63 - 1)],
        user: CurrentUser,
        session: DbSession,
        response: Response,
    ) -> BookingRequestResponse:
        # Apply ownership in the query so another user's booking looks missing.
        booking = session.scalar(
            select(BookingRequest).where(
                BookingRequest.id == request_id, BookingRequest.owner_id == user.id
            )
        )
        if booking is None:
            raise HTTPException(status_code=404, detail="Booking request not found.")
        response.headers["Cache-Control"] = "no-store"
        return BookingRequestResponse.model_validate(booking)

    return app
