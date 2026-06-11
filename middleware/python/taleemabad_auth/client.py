"""
HTTP client for calling Taleemabad auth service endpoints.
"""

import base64
import httpx
from typing import Optional, Dict, Any
from .models import (
    AuthConfig,
    VerifyTokenResponse,
    SyncUserProfileResponse,
    TokenPairResponse,
    LoginRequest,
)
from .exceptions import ServiceError, UnauthorizedError, InvalidTokenError


class TaleebabadAuthClient:
    """Async HTTP client for Taleemabad auth service."""

    def __init__(self, config: AuthConfig):
        self.config = config
        self.base_url = config.auth_service_url.rstrip("/")
        self.client = httpx.AsyncClient(timeout=config.timeout)
        self._basic_auth_header = self._build_basic_auth()

    def _build_basic_auth(self) -> str:
        """Build HTTP Basic Auth header value."""
        credentials = f"{self.config.client_id}:{self.config.client_secret}"
        encoded = base64.b64encode(credentials.encode()).decode()
        return f"Basic {encoded}"

    async def verify_token(self, token: str) -> VerifyTokenResponse:
        """
        Verify JWT token backend-to-backend.

        POST /api/verify-token
        Authorization: Basic client_id:client_secret
        Body: { "token": "<jwt>" }

        Returns:
            VerifyTokenResponse with valid flag and user (if valid)
        """
        url = f"{self.base_url}/api/verify-token"
        headers = {"Authorization": self._basic_auth_header}
        body = {"token": token}

        try:
            response = await self.client.post(url, json=body, headers=headers)

            if response.status_code == 401:
                raise UnauthorizedError("Invalid credentials")

            if response.status_code != 200:
                raise ServiceError(f"Verify token failed: {response.status_code}")

            data = response.json()
            return VerifyTokenResponse(**data)

        except httpx.RequestError as e:
            raise ServiceError(f"Failed to verify token: {e}")

    async def sync_user_profile(
        self, user_id: str, custom_fields: Dict[str, Any]
    ) -> SyncUserProfileResponse:
        """
        Sync enriched user profile data.

        POST /api/sync-user-profile
        Authorization: Basic client_id:client_secret
        Body: { "user_id": "<uuid>", "custom_fields": {...} }

        Returns:
            SyncUserProfileResponse with success flag
        """
        url = f"{self.base_url}/api/sync-user-profile"
        headers = {"Authorization": self._basic_auth_header}
        body = {"user_id": user_id, "custom_fields": custom_fields}

        try:
            response = await self.client.post(url, json=body, headers=headers)

            if response.status_code == 401:
                raise UnauthorizedError("Invalid credentials")

            if response.status_code not in (200, 201):
                raise ServiceError(f"Sync user profile failed: {response.status_code}")

            data = response.json()
            return SyncUserProfileResponse(**data)

        except httpx.RequestError as e:
            raise ServiceError(f"Failed to sync user profile: {e}")

    async def refresh(self, refresh_token: str) -> TokenPairResponse:
        """
        Refresh access token using refresh token.

        POST /api/refresh
        Body: { "refresh_token": "<token>" }

        Returns:
            TokenPairResponse with new access and refresh tokens
        """
        url = f"{self.base_url}/api/refresh"
        body = {"refresh_token": refresh_token}

        try:
            response = await self.client.post(url, json=body)

            if response.status_code == 401:
                raise UnauthorizedError("Refresh token invalid or expired")

            if response.status_code != 200:
                raise ServiceError(f"Refresh failed: {response.status_code}")

            data = response.json()
            return TokenPairResponse(**data)

        except httpx.RequestError as e:
            raise ServiceError(f"Failed to refresh token: {e}")

    async def logout(self, refresh_token: str) -> None:
        """
        Revoke refresh token (logout).

        POST /api/logout
        Body: { "refresh_token": "<token>" }
        """
        url = f"{self.base_url}/api/logout"
        body = {"refresh_token": refresh_token}

        try:
            response = await self.client.post(url, json=body)

            if response.status_code not in (200, 204):
                # Non-fatal: continue even if logout fails
                pass

        except httpx.RequestError:
            # Non-fatal: continue even if logout fails
            pass

    async def login(self, phone_or_email: str, password: str) -> TokenPairResponse:
        """
        Login with phone/email and password.

        POST /api/login
        Body: { "phone_or_email": "<phone or email>", "password": "<password>" }

        Returns:
            TokenPairResponse with access and refresh tokens
        """
        url = f"{self.base_url}/api/login"
        body = {"phone_or_email": phone_or_email, "password": password}

        try:
            response = await self.client.post(url, json=body)

            if response.status_code == 401:
                raise UnauthorizedError("Invalid credentials")

            if response.status_code != 200:
                raise ServiceError(f"Login failed: {response.status_code}")

            data = response.json()
            return TokenPairResponse(**data)

        except httpx.RequestError as e:
            raise ServiceError(f"Failed to login: {e}")

    async def close(self):
        """Close the HTTP client."""
        await self.client.aclose()

    async def __aenter__(self):
        """Async context manager entry."""
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.close()
