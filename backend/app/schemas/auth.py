"""Pydantic schemas for Phase 2 authentication, sessions, and admin RBAC."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 1024


def normalize_email(email: str) -> str:
    """Trim whitespace and lowercase email addresses consistently."""
    return email.strip().lower()


class RegisterRequest(BaseModel):
    """Public registration request (forbids extra fields to prevent mass assignment)."""

    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(min_length=2, max_length=120)
    email: EmailStr = Field(max_length=320)
    password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)
    confirm_password: str = Field(min_length=PASSWORD_MIN_LENGTH, max_length=PASSWORD_MAX_LENGTH)

    @field_validator("full_name")
    @classmethod
    def clean_full_name(cls, value: str) -> str:
        cleaned = " ".join(value.strip().split())
        if len(cleaned) < 2:
            raise ValueError("Full name must contain at least 2 characters.")
        return cleaned

    @field_validator("email")
    @classmethod
    def clean_email(cls, value: EmailStr) -> str:
        return normalize_email(str(value))

    @model_validator(mode="after")
    def passwords_match(self) -> RegisterRequest:
        if self.password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        if not self.password.strip():
            raise ValueError("Password cannot consist solely of whitespace.")
        return self


class LoginRequest(BaseModel):
    """Login credentials request."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr = Field(max_length=320)
    password: str = Field(min_length=1, max_length=PASSWORD_MAX_LENGTH)

    @field_validator("email")
    @classmethod
    def clean_email(cls, value: EmailStr) -> str:
        return normalize_email(str(value))


class UserPublic(BaseModel):
    """Safe user profile projection (never exposes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    full_name: str
    email: str
    role: Literal["user", "admin"]
    is_active: bool
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None = None


class RegisterResponse(BaseModel):
    """Response returned on successful registration."""

    message: str
    user: UserPublic


class AuthSessionResponse(BaseModel):
    """Safe metadata for login and refresh responses (no tokens in body)."""

    message: str
    user: UserPublic | None = None
    expires_in: int = 0
    mfa_required: bool = False


class MessageResponse(BaseModel):
    """Generic confirmation response."""

    message: str


class SessionItem(BaseModel):
    """Safe active session metadata (never exposes refresh_token_hash)."""

    id: uuid.UUID
    created_at: datetime
    expires_at: datetime
    is_current: bool


class SessionListResponse(BaseModel):
    """List of active sessions belonging to the authenticated user."""

    sessions: list[SessionItem]
    total: int


class AdminUserListResponse(BaseModel):
    """Paginated list of user accounts for administrators."""

    users: list[UserPublic]
    total: int


class AdminUserStatusUpdateRequest(BaseModel):
    """Request body for activating or deactivating a user account."""

    model_config = ConfigDict(extra="forbid")

    is_active: bool
