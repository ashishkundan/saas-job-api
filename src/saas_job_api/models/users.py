"""Request/response models for customer logins (admin principals scoped to a
tenant) and self-service password change."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# admin_principals.username is VARCHAR(100). Lower-case so the same person
# can't end up with two accounts that differ only by case (login matches
# the username exactly).
USERNAME_PATTERN = r"^[a-z0-9][a-z0-9._@-]{2,99}$"
PASSWORD_MIN = 12
PASSWORD_MAX = 200  # matches AdminLoginRequest.password


def _check_password(value: str) -> str:
    if len(value) < PASSWORD_MIN:
        raise ValueError(f"password must be at least {PASSWORD_MIN} characters")
    if len(value) > PASSWORD_MAX:
        raise ValueError(f"password must be at most {PASSWORD_MAX} characters")
    if not value.strip():
        raise ValueError("password must not be only spaces")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("password must not contain control characters")
    return value


class UserCreateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    username: str = Field(pattern=USERNAME_PATTERN)
    role: Literal["tenant_admin", "tenant_viewer"]
    # Shown once to the admin, who passes it on; the user must replace it at
    # first sign-in (must_change_password).
    temporary_password: str = Field(alias="temporaryPassword")

    @field_validator("temporary_password")
    @classmethod
    def _password(cls, value: str) -> str:
        return _check_password(value)


class UserUpdateRequest(BaseModel):
    """Enable/disable and/or change role. Password resets have their own call
    (POST .../reset-password) so a temporary password is never sent along
    with unrelated changes."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    is_active: bool | None = Field(default=None, alias="isActive")
    role: Literal["tenant_admin", "tenant_viewer"] | None = None

    @model_validator(mode="after")
    def _something_to_change(self) -> "UserUpdateRequest":
        if self.is_active is None and self.role is None:
            raise ValueError("give isActive and/or role")
        return self


class PlatformAdminCreateRequest(BaseModel):
    """A new platform admin: like a customer user, with a temporary password
    they must replace at first sign-in."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    username: str = Field(pattern=USERNAME_PATTERN)
    temporary_password: str = Field(alias="temporaryPassword")

    @field_validator("temporary_password")
    @classmethod
    def _password(cls, value: str) -> str:
        return _check_password(value)


class PlatformAdminUpdateRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    is_active: bool = Field(alias="isActive")


class PasswordResetRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    temporary_password: str = Field(alias="temporaryPassword")

    @field_validator("temporary_password")
    @classmethod
    def _password(cls, value: str) -> str:
        return _check_password(value)


class UserResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    user_id: str = Field(alias="userId")
    username: str
    role: str
    tenant_id: str = Field(alias="tenantId")
    is_active: bool = Field(alias="isActive")
    must_change_password: bool = Field(alias="mustChangePassword")
    created_at: datetime = Field(alias="createdAt")


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    current_password: str = Field(alias="currentPassword", max_length=PASSWORD_MAX)
    new_password: str = Field(alias="newPassword")

    @field_validator("new_password")
    @classmethod
    def _password(cls, value: str) -> str:
        return _check_password(value)
