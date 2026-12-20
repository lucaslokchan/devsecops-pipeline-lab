# secure-pipeline-lab

A small FastAPI service for equipment booking requests. Users submit requested dates and view their own requests. The service does not check availability or approve bookings. This personal DevSecOps lab demonstrates password hashing, access control, and a non-root container. CI/CD and AWS infrastructure are not included.

```mermaid
flowchart LR
    Client -->|Login or bearer token| API[FastAPI container]
    API -->|SQLAlchemy bound parameters| DB[(SQLite volume)]
```

## Run locally

On the first run, create `.env` with a random signing secret. Docker Compose reads this file. See `.env.example` for the available settings. The command refuses to overwrite an existing `.env`.

```sh
(umask 077; set -C; printf 'JWT_SECRET=%s\n' "$(openssl rand -hex 32)" > .env)
docker compose up --build -d
docker compose exec api python -m app.create_user demo-user
```

Enter a password when prompted. The service listens at `http://127.0.0.1:8000`. It stores booking requests and accounts in a Docker volume.

- `POST /login`: Send JSON with `username` and `password`. The response contains an `access_token`.
- `POST /booking-requests`: Send `Authorization: Bearer <access_token>` and JSON such as `{"equipment_name":"Projector","purpose":"Team workshop","start_date":"2027-01-15","end_date":"2027-01-17"}`. The response includes the request ID.
- `GET /booking-requests/{request_id}`: Send the same header. Another user's request returns the same `404` as a missing request.

## Security controls

The API stores bcrypt password hashes and rejects expired tokens. Tokens expire after 15 minutes by default. The token identifies the owner on writes. The database query filters by owner on reads. SQLAlchemy passes input as query parameters, separate from the SQL. The image runs as a non-root user. Its health check expects `401` from the protected booking request route.

The client-to-API boundary carries passwords and tokens. The SQLite volume holds password hashes and private booking requests. Compose binds to loopback for local use. Add HTTPS and login rate limits before exposing the service to a network.

## Run the tests

Use Python 3.12. The tests generate their own credentials and use temporary databases.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q
```
