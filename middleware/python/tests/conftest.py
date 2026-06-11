"""
Pytest configuration and fixtures for Taleemabad auth tests.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock
from fastapi import FastAPI, Depends
from starlette.testclient import TestClient
from taleemabad_auth import (
    TaleebabadAuth,
    require_user,
    TaleebabadAuthClient,
    AuthConfig,
    AuthUser,
    VerifyTokenResponse,
    TokenPairResponse,
)


@pytest.fixture
def auth_config():
    """Test auth configuration."""
    return AuthConfig(
        auth_service_url="http://localhost:8080",
        client_id="test-org-uuid-1234",
        client_secret="test-secret-key",
        token_source="header",
        timeout=10,
    )


@pytest.fixture
def mock_client(auth_config):
    """Mock Taleemabad auth client."""
    client = AsyncMock(spec=TaleebabadAuthClient)
    client.config = auth_config
    return client


@pytest.fixture
def test_user():
    """Test user."""
    return AuthUser(
        id="user-uuid-1234",
        username="testuser",
        email="test@example.com",
        phone="+923001234567",
    )


@pytest.fixture
def valid_token():
    """Valid JWT token for testing."""
    return "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLXV1aWQtMTIzNCIsIm9yZ19pZCI6InRlc3Qtb3JnLXV1aWQtMTIzNCIsInVzZXJuYW1lIjoidGVzdHVzZXIiLCJleHAiOjk5OTk5OTk5OTl9.signature"


@pytest.fixture
def verify_token_response(test_user):
    """Mock verify token response."""
    return VerifyTokenResponse(
        valid=True,
        user=test_user,
        expires_at=9999999999,
    )


@pytest.fixture
def token_pair_response():
    """Mock token pair response."""
    return TokenPairResponse(
        access_token="new-access-token",
        refresh_token="new-refresh-token",
        expires_in=3600,
    )


@pytest.fixture
def test_app(mock_client):
    """Test FastAPI app with Taleemabad auth."""
    app = FastAPI()

    auth = TaleebabadAuth(
        auth_service_url="http://localhost:8080",
        client_id="test-org-uuid-1234",
        client_secret="test-secret-key",
    )

    # Override with mock client
    auth.client = mock_client

    # Register a test hook
    @auth.register_hook("enrich_user_claims")
    async def enrich(user_id: str) -> dict:
        return {
            "role": "teacher",
            "permissions": {"create_class": True, "grade_students": True},
        }

    # Add middleware
    app.add_middleware(auth.middleware)

    # Protected endpoint
    @app.get("/protected")
    async def protected(user=Depends(require_user)):
        return {"username": user.username}

    # Optional auth endpoint (no require_user)
    @app.get("/optional")
    async def optional(request):
        if hasattr(request.state, "user"):
            return {"username": request.state.user.username}
        else:
            return {"username": "anonymous"}

    return app


@pytest.fixture
def test_client(test_app):
    """Test client for FastAPI app."""
    return TestClient(test_app)
