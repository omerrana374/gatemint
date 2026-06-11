"""
Taleemabad Auth — Zero-auth middleware for FastAPI applications.

Client integration (in your FastAPI app):

    from fastapi import FastAPI, Depends
    from taleemabad_auth import TaleebabadAuth, require_user

    app = FastAPI()

    # Initialize middleware
    auth = TaleebabadAuth(
        auth_service_url="https://auth.taleemabad.com",
        client_id="your-org-uuid",
        client_secret="your-secret",
    )

    # Register enrichment hook
    @auth.register_hook("enrich_user_claims")
    async def enrich(user_id: str) -> dict:
        return await your_db.fetch_user_role(user_id)

    # Add to app
    app.add_middleware(auth.middleware)

    # Protect routes
    @app.get("/protected")
    async def protected(user=Depends(require_user)):
        return {"user": user.username}
"""

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from .models import (
    AuthConfig,
    AuthUser,
    TokenClaims,
    VerifyTokenResponse,
    SyncUserProfileRequest,
    SyncUserProfileResponse,
    TokenPairResponse,
    LoginRequest,
)
from .exceptions import (
    AuthError,
    TokenExpiredError,
    InvalidTokenError,
    UnauthorizedError,
    MissingTokenError,
    HookNotRegisteredError,
    SyncError,
    ServiceError,
)
from .client import TaleebabadAuthClient
from .hooks import HookRegistry
from .token import TokenManager
from .middleware import TaleebabadMiddleware


__version__ = "0.1.0"

__all__ = [
    # Main API
    "TaleebabadAuth",
    "require_user",
    # Models
    "AuthConfig",
    "AuthUser",
    "TokenClaims",
    "VerifyTokenResponse",
    "SyncUserProfileRequest",
    "SyncUserProfileResponse",
    "TokenPairResponse",
    "LoginRequest",
    # Exceptions
    "AuthError",
    "TokenExpiredError",
    "InvalidTokenError",
    "UnauthorizedError",
    "MissingTokenError",
    "HookNotRegisteredError",
    "SyncError",
    "ServiceError",
    # Components
    "TaleebabadAuthClient",
    "HookRegistry",
    "TokenManager",
    "TaleebabadMiddleware",
]


class TaleebabadAuth:
    """
    Main Taleemabad auth interface.

    Client instantiates this once in their app, then uses it to:
    - Register hooks
    - Add middleware to FastAPI app
    - Call logout endpoint
    """

    def __init__(
        self,
        auth_service_url: str,
        client_id: str,
        client_secret: str,
        token_source: str = "header",
        schema: dict = None,
        user_field_map: dict = None,
        timeout: int = 10,
    ):
        """
        Initialize Taleemabad auth.

        Args:
            auth_service_url: Base URL of Taleemabad auth service
            client_id: Organization UUID (from Taleemabad team)
            client_secret: Organization secret (from Taleemabad team)
            token_source: Where to extract token from: "header" (default), "session", or "cookie"
            schema: Optional schema definition (for future validation)
            user_field_map: Optional dict mapping Taleemabad field names to client column names
                Example: {"id": "user_id", "username": "user_name", "email": "email_id"}
            timeout: HTTP request timeout in seconds

        Raises:
            ValueError: If client_id or client_secret is empty or None
        """
        # Validate credentials are not empty
        if not client_id or not str(client_id).strip():
            raise ValueError(
                "TALEEMABAD_CLIENT_ID is empty or not set. "
                "Did you forget to create .env or populate it with credentials from Taleemabad? "
                "See docs/CLIENT_INTEGRATION_GUIDE_V2.md for setup instructions."
            )
        if not client_secret or not str(client_secret).strip():
            raise ValueError(
                "TALEEMABAD_CLIENT_SECRET is empty or not set. "
                "Did you forget to create .env or populate it with credentials from Taleemabad? "
                "See docs/CLIENT_INTEGRATION_GUIDE_V2.md for setup instructions."
            )

        self.config = AuthConfig(
            auth_service_url=auth_service_url,
            client_id=client_id,
            client_secret=client_secret,
            token_source=token_source,
            timeout=timeout,
        )
        self.client = TaleebabadAuthClient(self.config)
        self.hooks = HookRegistry()
        self.schema = schema or {}
        self.user_field_map = user_field_map or {}

        # Bind the middleware to the client and hooks
        self.middleware = TaleebabadMiddleware(
            None,  # app will be provided by add_middleware
            self.client,
            self.hooks,
            self.config,
            self.user_field_map,
        )

    def register_hook(self, name: str):
        """
        Decorator to register a hook.

        Usage:
            @auth.register_hook("enrich_user_claims")
            async def enrich(user_id: str) -> dict:
                return {"role": "teacher", "permissions": {...}}

            @auth.register_hook("on_user_verified")
            async def on_verified(user, claims):
                print(f"User {user.username} verified")
        """
        return self.hooks.register_hook(name)

    async def logout(self, request: Request):
        """
        Logout user by revoking refresh token and deleting cookies.

        Call this from your logout endpoint (one-liner):

            @app.post("/api/logout")
            async def logout(request: Request):
                return await auth.logout(request)
        """
        refresh_token = TokenManager.get_refresh_token(request)

        if refresh_token:
            try:
                await self.client.logout(refresh_token)
            except Exception:
                # Non-fatal: continue even if logout fails
                pass

        response = JSONResponse({"message": "logged out"})
        response.delete_cookie("taleemabad_refresh_token", path="/", httponly=True, samesite="Lax")
        return response

    async def close(self):
        """Close HTTP client resources."""
        await self.client.close()


def require_user(request: Request) -> AuthUser:
    """
    FastAPI dependency to require authenticated user.

    Use on protected routes:

        @app.get("/protected")
        async def protected(user=Depends(require_user)):
            return {"username": user.username}

    Raises:
        HTTPException(401) if user is not authenticated
    """
    if not hasattr(request.state, "user"):
        raise HTTPException(status_code=401, detail="Unauthorized")

    return request.state.user
