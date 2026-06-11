"""
Tests for TaleebabadMiddleware.
"""

import pytest
from unittest.mock import AsyncMock
from taleemabad_auth import (
    VerifyTokenResponse,
    AuthUser,
)


@pytest.mark.asyncio
async def test_middleware_with_valid_token(test_client, mock_client, test_user):
    """Test middleware with valid token."""
    # Setup mock responses
    mock_client.verify_token.return_value = VerifyTokenResponse(
        valid=True,
        user=test_user,
        expires_at=9999999999,
    )
    mock_client.sync_user_profile.return_value = AsyncMock(return_value=None)

    # Make request with valid token
    response = test_client.get(
        "/protected",
        headers={"Authorization": "Bearer valid-token-123"},
    )

    assert response.status_code == 200
    assert response.json()["username"] == "testuser"

    # Verify middleware called the right methods
    mock_client.verify_token.assert_called_once()
    mock_client.sync_user_profile.assert_called_once()


@pytest.mark.asyncio
async def test_middleware_with_missing_token(test_client, mock_client):
    """Test middleware with missing token (optional auth)."""
    # Request without token
    response = test_client.get("/optional")

    assert response.status_code == 200
    assert response.json()["username"] == "anonymous"

    # Verify verify_token was NOT called
    mock_client.verify_token.assert_not_called()


@pytest.mark.asyncio
async def test_middleware_with_invalid_token(test_client, mock_client):
    """Test middleware with invalid token."""
    # Setup mock to return invalid token response
    mock_client.verify_token.return_value = VerifyTokenResponse(
        valid=False,
        error="Token invalid",
    )

    # Make request with invalid token
    response = test_client.get(
        "/optional",
        headers={"Authorization": "Bearer invalid-token"},
    )

    # Should pass through without user attached
    assert response.status_code == 200
    assert response.json()["username"] == "anonymous"


@pytest.mark.asyncio
async def test_middleware_protected_route_requires_user(test_client, mock_client):
    """Test protected route returns 401 without user."""
    response = test_client.get("/protected")

    assert response.status_code == 401


@pytest.mark.asyncio
async def test_middleware_calls_enrichment_hook(
    test_client, mock_client, test_user
):
    """Test middleware calls enrichment hook."""
    mock_client.verify_token.return_value = VerifyTokenResponse(
        valid=True,
        user=test_user,
        expires_at=9999999999,
    )
    mock_client.sync_user_profile.return_value = AsyncMock(return_value=None)

    response = test_client.get(
        "/protected",
        headers={"Authorization": "Bearer valid-token"},
    )

    # Hook should have been called and custom fields synced
    mock_client.sync_user_profile.assert_called_once()

    # Check that the sync was called with enriched data
    call_args = mock_client.sync_user_profile.call_args
    custom_fields = call_args[0][1]  # Second argument is custom_fields

    assert "role" in custom_fields
    assert custom_fields["role"] == "teacher"


@pytest.mark.asyncio
async def test_middleware_sync_failure_non_fatal(
    test_client, mock_client, test_user
):
    """Test middleware continues even if sync fails."""
    mock_client.verify_token.return_value = VerifyTokenResponse(
        valid=True,
        user=test_user,
        expires_at=9999999999,
    )
    # Sync fails
    mock_client.sync_user_profile.side_effect = Exception("Sync failed")

    # Request should still succeed
    response = test_client.get(
        "/protected",
        headers={"Authorization": "Bearer valid-token"},
    )

    # Should still work despite sync failure
    assert response.status_code == 200
    assert response.json()["username"] == "testuser"


@pytest.mark.asyncio
async def test_middleware_attaches_user_and_claims(
    test_client, mock_client, test_user
):
    """Test middleware attaches user and claims to request state."""
    mock_client.verify_token.return_value = VerifyTokenResponse(
        valid=True,
        user=test_user,
        expires_at=9999999999,
    )
    mock_client.sync_user_profile.return_value = AsyncMock(return_value=None)

    response = test_client.get(
        "/protected",
        headers={"Authorization": "Bearer valid-token"},
    )

    assert response.status_code == 200
    # Endpoint returns user.username, confirming request.state.user was set
    assert response.json()["username"] == "testuser"


@pytest.mark.asyncio
async def test_token_refresh_flow(test_client, mock_client, test_user):
    """Test automatic token refresh flow."""
    from taleemabad_auth import TokenPairResponse

    # First call returns invalid (expired token)
    # Second call (after refresh) returns valid
    mock_client.verify_token.side_effect = [
        VerifyTokenResponse(valid=False, error="Token expired"),
        VerifyTokenResponse(valid=True, user=test_user, expires_at=9999999999),
    ]

    mock_client.refresh.return_value = TokenPairResponse(
        access_token="new-access-token",
        refresh_token="new-refresh-token",
        expires_in=3600,
    )

    mock_client.sync_user_profile.return_value = AsyncMock(return_value=None)

    # Request with refresh token in cookie
    response = test_client.get(
        "/protected",
        headers={"Authorization": "Bearer expired-token"},
        cookies={"refresh_token": "refresh-token-123"},
    )

    # Should succeed after refresh
    assert response.status_code == 200

    # Verify refresh was attempted
    mock_client.refresh.assert_called_once_with("refresh-token-123")
