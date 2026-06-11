from pydantic import BaseModel
from typing import Optional, Dict, Any


class AuthUser(BaseModel):
    id: str
    username: str
    email: str
    phone: str


class TokenClaims(BaseModel):
    user: AuthUser
    custom_fields: Dict[str, Any]
    expires_at: int


class AuthConfig(BaseModel):
    auth_service_url: str
    client_id: str
    client_secret: str
    token_source: str = "session"
    timeout: int = 10


class VerifyTokenResponse(BaseModel):
    valid: bool
    user: Optional[AuthUser] = None
    expires_at: Optional[int] = None
    error: Optional[str] = None


class SyncUserProfileResponse(BaseModel):
    success: bool
    error: Optional[str] = None
