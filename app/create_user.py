import argparse
import sys
from getpass import getpass

from pydantic import TypeAdapter, ValidationError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import hash_password
from app.db import Base, User, create_database_engine
from app.schemas import Username
from app.settings import database_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a local API user.")
    parser.add_argument("username")
    args = parser.parse_args()
    try:
        username = TypeAdapter(Username).validate_python(args.username)
    except ValidationError:
        parser.error("Use 1 to 64 letters, digits, periods, underscores, or hyphens.")

    if not sys.stdin.isatty():
        parser.error("Run this command in an interactive terminal.")
    password = getpass("Password: ").encode("utf-8")
    if not 12 <= len(password) <= 72:
        parser.error("Use a password of 12 to 72 bytes.")
    if password != getpass("Confirm password: ").encode("utf-8"):
        parser.error("Passwords do not match.")

    engine = create_database_engine(database_path())
    try:
        Base.metadata.create_all(engine)
        with Session(engine) as session:
            session.add(User(username=username, password_hash=hash_password(password)))
            session.commit()
    except IntegrityError:
        parser.error("Username already exists.")
    finally:
        engine.dispose()
    print(f"Created user {username}.")


if __name__ == "__main__":
    main()
