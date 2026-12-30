"""Secure CLI command to initialize the first ZORO SENTINEL administrator.

Usage (PowerShell from backend/):
    .\\.venv\\Scripts\\python.exe -m app.cli.create_admin

No default credentials are created and passwords are never accepted as CLI flags.
"""

from __future__ import annotations

import getpass
import sys

from pydantic import EmailStr, TypeAdapter, ValidationError

from app.database.base import utc_now
from app.database.session import SessionLocal
from app.models.user import User
from app.schemas.auth import PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH, normalize_email
from app.security.passwords import hash_password

_EMAIL_ADAPTER = TypeAdapter(EmailStr)


def main() -> int:
    print("ZORO SENTINEL — Administrator Initialization")
    print("--------------------------------------------")

    full_name = input("Full name: ").strip()
    if len(full_name) < 2:
        print("Error: Full name must be at least 2 characters.", file=sys.stderr)
        return 1

    raw_email = input("Admin email: ").strip()
    try:
        validated_email = str(_EMAIL_ADAPTER.validate_python(raw_email))
    except ValidationError:
        print("Error: Enter a valid email address.", file=sys.stderr)
        return 1
    email = normalize_email(validated_email)

    password = getpass.getpass(f"Password (min {PASSWORD_MIN_LENGTH} chars, hidden): ")
    if len(password) < PASSWORD_MIN_LENGTH or len(password) > PASSWORD_MAX_LENGTH:
        print(
            f"Error: Password length must be between {PASSWORD_MIN_LENGTH} "
            f"and {PASSWORD_MAX_LENGTH} characters.",
            file=sys.stderr,
        )
        return 1

    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        print("Error: Passwords do not match.", file=sys.stderr)
        return 1

    db = SessionLocal()
    try:
        existing = db.query(User).filter(User.email == email).first()
        if existing is not None:
            print("Error: An account with that email already exists.", file=sys.stderr)
            return 1

        now = utc_now()
        admin = User(
            full_name=" ".join(full_name.split()),
            email=email,
            password_hash=hash_password(password),
            role="admin",
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        db.add(admin)
        db.commit()
        db.refresh(admin)
        print(f"Administrator account initialized successfully (id={admin.id}).")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
