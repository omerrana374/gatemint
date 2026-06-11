"""
Pydantic data models for Taleemabad auth.
"""

from pydantic import BaseModel, Field
from typing import Optional, Dict, Any
from datetime import datetime


class AuthConfig(BaseModel):
    """Configuration for Taleemabad Auth Client."""
    auth_service_url: str = Field(..., description="Base URL of Taleemabad auth service")
    client_id: str = Field(..., description="Organization UUID (from Taleemabad)")
    client_secret: str = Field(..., description="Organization secret (from Taleemabad)")
    token_source: str = Field(default="header", description="Token source: 'header', 'session', or 'cookie'")
    timeout: int = Field(default=10, description="HTTP request timeout in seconds")

    class Config:
        validate_assignment = True


class AuthUser(BaseModel):
    """Core user fields from Taleemabad."""
    id: str = Field(..., description="User UUID")
    username: str = Field(..., description="Username")
    email: str = Field(..., description="Email address")
    phone: str = Field(..., description="Phone number")

    class Config:
        validate_assignment = True


class TokenClaims(BaseModel):
    """User with verified claims and enriched custom fields."""
    user: AuthUser
    custom_fields: Dict[str, Any] = Field(default_factory=dict, description="Client-specific enriched data")
    expires_at: Optional[int] = Field(default=None, description="Token expiry timestamp")

    class Config:
        validate_assignment = True


class VerifyTokenResponse(BaseModel):
    """Response from /api/verify-token."""
    valid: bool
    user: Optional[AuthUser] = None
    error: Optional[str] = None
    expires_at: Optional[int] = None


class SyncUserProfileRequest(BaseModel):
    """Request to /api/sync-user-profile."""
    user_id: str
    custom_fields: Dict[str, Any] = Field(default_factory=dict)


class SyncUserProfileResponse(BaseModel):
    """Response from /api/sync-user-profile."""
    success: bool


class TokenPairResponse(BaseModel):
    """Response from /api/login or /api/refresh."""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class LoginRequest(BaseModel):
    """Request to /api/login."""
    phone_or_email: str
    password: str
