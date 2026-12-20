import secrets
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import ALGORITHM, ISSUER, hash_password
from app.db import User, create_database_engine
from app.main import create_app
from app.settings import Settings

BOOKINGS = "/booking-requests"
BOOKING = {
    "equipment_name": "Projector",
    "purpose": "Engineer's workshop",
    "start_date": "2027-01-15",
    "end_date": "2027-01-17",
}


@pytest.fixture(scope="module")
def accounts():
    return {
        username: (password, hash_password(password.encode("utf-8")))
        for username in ("alice", "bob")
        for password in (secrets.token_urlsafe(24),)
    }


@pytest.fixture
def api(tmp_path, accounts):
    settings = Settings(tmp_path / "test.db", secrets.token_hex(32))
    with TestClient(create_app(settings)) as client:
        engine = create_database_engine(settings.database_path)
        try:
            with Session(engine) as session:
                session.add_all(
                    User(username=username, password_hash=password_hash)
                    for username, (_, password_hash) in accounts.items()
                )
                session.commit()
        finally:
            engine.dispose()
        yield client, settings


def login(client, username, password):
    return client.post("/login", json={"username": username, "password": password})


def authorization(client, accounts, username="alice"):
    response = login(client, username, accounts[username][0])
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["token_type"] == "bearer"
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_invalid_credentials_look_the_same(api, accounts):
    client, _ = api
    wrong = login(client, "alice", secrets.token_urlsafe(24))
    unknown = login(client, "unknown", accounts["alice"][0])
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    assert wrong.headers["www-authenticate"] == "Bearer"


def test_validation_does_not_echo_password(api):
    client, _ = api
    password = "é" * 37
    response = login(client, "alice", password)
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "password"]
    assert password not in response.text


def test_booking_routes_require_authentication(api):
    client, _ = api
    assert client.post(BOOKINGS, json=BOOKING).status_code == 401
    assert client.get(f"{BOOKINGS}/1").status_code == 401
    assert (
        client.get(
            f"{BOOKINGS}/1", headers={"Authorization": "Bearer invalid"}
        ).status_code
        == 401
    )


@pytest.mark.parametrize(
    "kind", ["expired", "missing_expiry", "wrong_key", "old_issuer", "unknown_user"]
)
def test_rejected_tokens(api, kind):
    client, settings = api
    now = datetime.now(UTC)
    key = settings.jwt_secret
    claims = {"sub": "1", "iss": ISSUER, "iat": now, "exp": now + timedelta(minutes=5)}
    if kind == "expired":
        claims.update(iat=now - timedelta(minutes=2), exp=now - timedelta(minutes=1))
    elif kind == "missing_expiry":
        del claims["exp"]
    elif kind == "wrong_key":
        key = secrets.token_hex(32)
    elif kind == "old_issuer":
        claims["iss"] = "secure-pipeline-lab"
    else:
        claims["sub"] = "999"
    token = jwt.encode(claims, key, algorithm=ALGORITHM)
    assert (
        client.get(
            f"{BOOKINGS}/1", headers={"Authorization": f"Bearer {token}"}
        ).status_code
        == 401
    )


def test_booking_roundtrip_and_owner_only(api, accounts):
    client, settings = api
    alice = authorization(client, accounts)
    bob = authorization(client, accounts, "bob")
    created = client.post(BOOKINGS, json=BOOKING, headers=alice)
    assert created.status_code == 201
    request_id = created.json()["id"]
    assert created.json() == {"id": request_id, **BOOKING}

    owned = client.get(f"{BOOKINGS}/{request_id}", headers=alice)
    assert owned.status_code == 200
    assert owned.json() == created.json()

    foreign = client.get(f"{BOOKINGS}/{request_id}", headers=bob)
    missing = client.get(f"{BOOKINGS}/{request_id + 1}", headers=bob)
    assert foreign.status_code == missing.status_code == 404
    assert foreign.json() == missing.json()

    with TestClient(create_app(settings)) as restarted:
        assert (
            restarted.get(f"{BOOKINGS}/{request_id}", headers=alice).json()
            == created.json()
        )


def test_booking_validation(api, accounts):
    client, _ = api
    headers = authorization(client, accounts)
    assert (
        client.post(
            BOOKINGS, json={**BOOKING, "owner_id": 2}, headers=headers
        ).status_code
        == 422
    )
    assert (
        client.post(
            BOOKINGS, json={**BOOKING, "equipment_name": " "}, headers=headers
        ).status_code
        == 422
    )
    response = client.post(
        BOOKINGS, json={**BOOKING, "end_date": "2027-01-14"}, headers=headers
    )
    assert response.status_code == 422
    assert (
        client.get(f"{BOOKINGS}/9223372036854775808", headers=headers).status_code
        == 422
    )


def test_provisioned_user_has_a_hash_and_can_log_in(tmp_path, monkeypatch):
    from app import create_user
    from app.auth import password_matches

    path = tmp_path / "provisioning.db"
    settings = Settings(path, secrets.token_hex(32))
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv("DATABASE_PATH", str(path))
    monkeypatch.setattr("sys.argv", ["create_user", "demo-user"])
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr(create_user, "getpass", lambda _: password)
    create_user.main()

    engine = create_database_engine(path)
    try:
        with Session(engine) as session:
            stored = session.scalar(
                select(User.password_hash).where(User.username == "demo-user")
            )
            assert stored and stored != password and password_matches(password, stored)
    finally:
        engine.dispose()
    with TestClient(create_app(settings)) as client:
        assert login(client, "demo-user", password).status_code == 200


@pytest.mark.parametrize("value", [None, "REPLACE_WITH_RANDOM_SECRET"])
def test_missing_or_placeholder_secret_is_rejected(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("JWT_SECRET", raising=False)
    else:
        monkeypatch.setenv("JWT_SECRET", value)
    with pytest.raises(ValueError, match="JWT_SECRET"):
        create_app()
