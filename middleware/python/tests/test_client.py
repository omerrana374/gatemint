"""
Tests for TaleebabadAuthClient.
"""

import pytest
from unittest.mock import AsyncMock, patch
from httpx import RequestError
from taleemabad_auth import (
    TaleebabadAuthClient,
    VerifyTokenResponse,
    SyncUserProfileResponse,
    TokenPairResponse,
    UnauthorizedError,
    ServiceError,
    AuthUser,
)


@pytest.mark.asyncio
async def test_verify_token_valid(auth_config, mock_client):
    """Test verifying a valid token."""
    client = TaleebabadAuthClient(auth_config)

    test_response = VerifyTokenResponse(
        valid=True,
        user=AuthUser(
            id="user-123",
            username="testuser",
            email="test@example.com",
            phone="+923001234567",
        ),
        expires_at=9999999999,
    )

    # Mock httpx post
    with patch.object(client.client, "post") as mock_post:
        mock_response = AsyncMock()
        mock_response.status_code = 200
        mock_response.json.return_value = test_response.model_dump()
        mock_post.return_value = mock_response

        result = await client.verify_token("valid-token-123")

        assert result.valid is True
        assert result.user.username == "testuser"
        assert result.expires_at == 9999999999

        # Verify it was called with correct URL and auth header
        mock_post.assert_called_once()
        call_args = mock_post.call_args
        assert "/api/verify-token" in call_args[0][0]
        assert "Authorization" in call_args[1]["headers"]


@pytest.mark.asyncio
async def test_verify_token_invalid(auth_config):
    """Test verifying an invalid token."""
    client = TaleebabadAuthClient(auth_config)

    with patch.object(client.client, "post") as mock_post:
        mock_response = AsyncMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "valid": False,
            "error": "Token invalid or expired",
        }
        mock_post.return_value = mock_response

        result = await client.verify_token("invalid-token")

        assert result.valid is False


@pytest.mark.asyncio
async def test_verify_token_bad_credentials(auth_config):
    """Test verify token with bad credentials."""
    client = TaleebabadAuthClient(auth_config)

    with patch.object(client.client, "post") as mock_post:
        mock_response = AsyncMock()
        mock_response.status_code = 401
        mock_post.return_value = mock_response

        with pytest.raises(UnauthorizedError):
            await client.verify_token("some-token")


@pytest.mark.asyncio
async def test_sync_user_profile(auth_config):
    """Test syncing user profile."""
    client = TaleebabadAuthClient(auth_config)

    custom_fields = {
        "role": "teacher",
        "permissions": {"create_class": True},
    }

    with patch.object(client.client, "post") as mock_post:
        mock_response = AsyncMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"success": True}
        mock_post.return_value = mock_response

        result = await client.sync_user_profile("user-uuid", custom_fields)

        assert result.success is True

        # Verify the request body
        call_args = mock_post.call_args
        assert call_args[1]["json"]["user_id"] == "user-uuid"
        assert call_args[1]["json"]["custom_fields"] == custom_fields


@pytest.mark.asyncio
async def test_refresh_token(auth_config):
    """Test refreshing access token."""
    client = TaleebabadAuthClient(auth_config)

    with patch.object(client.client, "post") as mock_post:
        mock_response = AsyncMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "access_token": "new-access-token",
            "refresh_token": "new-refresh-token",
            "expires_in": 3600,
        }
        mock_post.return_value = mock_response

        result = await client.refresh("old-refresh-token")

        assert result.access_token == "new-access-token"
        assert result.refresh_token == "new-refresh-token"


@pytest.mark.asyncio
async def test_refresh_token_expired(auth_config):
    """Test refresh with expired refresh token."""
    client = TaleebabadAuthClient(auth_config)

    with patch.object(client.client, "post") as mock_post:
        mock_response = AsyncMock()
        mock_response.status_code = 401
        mock_post.return_value = mock_response

        with pytest.raises(UnauthorizedError):
            await client.refresh("expired-refresh-token")


@pytest.mark.asyncio
async def test_logout(auth_config):
    """Test logout (non-fatal if fails)."""
    client = TaleebabadAuthClient(auth_config)

    with patch.object(client.client, "post") as mock_post:
        mock_response = AsyncMock()
        mock_response.status_code = 200
        mock_post.return_value = mock_response

        # Should not raise even if logout fails
        await client.logout("refresh-token")

        mock_post.assert_called_once()


@pytest.mark.asyncio
async def test_login(auth_config):
    """Test login."""
    client = TaleebabadAuthClient(auth_config)

    with patch.object(client.client, "post") as mock_post:
        mock_response = AsyncMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "access_token": "access-token-123",
            "refresh_token": "refresh-token-123",
            "expires_in": 3600,
        }
        mock_post.return_value = mock_response

        result = await client.login("+923001234567", "password123")

        assert result.access_token == "access-token-123"

        # Verify request body
        call_args = mock_post.call_args
        assert call_args[1]["json"]["phone_or_email"] == "+923001234567"
        assert call_args[1]["json"]["password"] == "password123"


@pytest.mark.asyncio
async def test_http_error_handling(auth_config):
    """Test HTTP error handling."""
    client = TaleebabadAuthClient(auth_config)

    with patch.object(client.client, "post") as mock_post:
        mock_post.side_effect = RequestError("Connection failed")

        with pytest.raises(ServiceError):
            await client.verify_token("some-token")
