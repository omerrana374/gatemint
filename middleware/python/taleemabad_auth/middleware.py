"""
Taleemabad auth middleware for FastAPI.
"""

import logging
from typing import Callable
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from .models import AuthConfig, AuthUser, TokenClaims
from .client import TaleebabadAuthClient
from .hooks import HookRegistry
from .token import TokenManager
from .exceptions import (
    AuthError,
    TokenExpiredError,
    ServiceError,
    SyncError,
)

logger = logging.getLogger(__name__)


class TaleebabadMiddleware(BaseHTTPMiddleware):
    """
    FastAPI/Starlette middleware that intercepts every request.

    Per-request flow:
    1. Extract token from request (configurable source)
    2. If no token → pass through (allow unauthenticated access)
    3. Verify token backend-to-backend
    4. If token expired → auto-refresh
    5. Call enrichUserClaims hook (client's custom enrichment)
    6. Sync enriched data to Taleemabad
    7. Attach user + claims to request.state
    8. Continue to route handler
    """

    def __init__(
        self,
        app,
        client: TaleebabadAuthClient,
        hooks: HookRegistry,
        config: AuthConfig,
        user_field_map: dict = None,
    ):
        super().__init__(app)
        self.client = client
        self.hooks = hooks
        self.config = config
        self.user_field_map = user_field_map or {}
        self.token_manager = TokenManager()

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """Process request through the middleware."""
        try:
            # Step 1: Extract token from request
            token = self.token_manager.extract_token(request, self.config.token_source)

            # Step 2: If no token, allow pass-through (route can use require_user to block)
            if not token:
                response = await call_next(request)
                return response

            # Step 3: Verify token backend-to-backend
            verify_response = await self.client.verify_token(token)

            # If token is invalid and looks expired, try to refresh
            if not verify_response.valid:
                refresh_token = self.token_manager.get_refresh_token(request)

                if refresh_token and self.token_manager.is_expired(token):
                    try:
                        # Refresh the token
                        new_tokens = await self.client.refresh(refresh_token)
                        token = new_tokens.access_token

                        # Verify the new token
                        verify_response = await self.client.verify_token(token)

                        if not verify_response.valid:
                            # Token still invalid, continue without user
                            response = await call_next(request)
                            return response

                    except AuthError:
                        # Refresh failed, continue without user
                        response = await call_next(request)
                        return response

                else:
                    # Token invalid but not expired, or no refresh token
                    response = await call_next(request)
                    return response

            # Step 4: Extract user from verification response
            user = verify_response.user
            if not user:
                response = await call_next(request)
                return response

            # Step 5: Call enrichUserClaims hook
            custom_fields = await self.hooks.call_hook(
                "enrich_user_claims", user.id
            )

            # Step 6: Sync enriched data to Taleemabad (non-blocking)
            try:
                await self.client.sync_user_profile(user.id, custom_fields)
            except ServiceError as e:
                # Non-fatal: log and continue
                logger.warning(f"Failed to sync user profile: {e}")
            except Exception as e:
                # Catch all exceptions to prevent sync from blocking request
                logger.warning(f"Unexpected error syncing user profile: {e}")

            # Step 7: Attach user + claims to request.state
            claims = TokenClaims(
                user=user,
                custom_fields=custom_fields,
                expires_at=verify_response.expires_at,
            )
            # Apply field mapping if configured
            mapped_user = self._apply_field_map(user.dict())
            request.state.user = mapped_user
            request.state.claims = claims

            # Step 8: Call on_user_verified hook (optional)
            await self.hooks.call_hook("on_user_verified", user, claims)

            # Step 9: Continue to route handler
            response = await call_next(request)

            # Step 10: If tokens were refreshed, update response with new tokens
            if "new_tokens" in locals():
                self.token_manager.store_tokens_in_cookies(
                    response,
                    new_tokens.access_token,
                    new_tokens.refresh_token,
                    new_tokens.expires_in,
                )

            return response

        except Exception as e:
            # Catch any unexpected errors and log them
            logger.error(f"Unexpected error in Taleemabad middleware: {e}")

            # Continue anyway (don't block the request)
            response = await call_next(request)
            return response

    def _apply_field_map(self, user_dict: dict) -> dict:
        """Apply user_field_map to translate Taleemabad field names to client's column names."""
        if not self.user_field_map:
            return user_dict

        mapped = {}
        for taleemabad_name, value in user_dict.items():
            client_name = self.user_field_map.get(taleemabad_name, taleemabad_name)
            mapped[client_name] = value
        return mapped
