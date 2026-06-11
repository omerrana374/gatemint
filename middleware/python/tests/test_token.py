"""
Tests for TokenManager.
"""

import pytest
import time
from unittest.mock import MagicMock
from starlette.requests import Request
from taleemabad_auth import TokenManager


def test_extract_token_from_header():
    """Test extracting token from Authorization header."""
    request = MagicMock(spec=Request)
    request.headers.get.return_value = "Bearer valid-token-123"

    token = TokenManager.extract_token(request, "header")

    assert token == "valid-token-123"


def test_extract_token_from_header_missing():
    """Test extracting token when header is missing."""
    request = MagicMock(spec=Request)
    request.headers.get.return_value = ""

    token = TokenManager.extract_token(request, "header")

    assert token is None


def test_extract_token_from_header_malformed():
    """Test extracting token from malformed header."""
    request = MagicMock(spec=Request)
    request.headers.get.return_value = "Malformed-header"

    token = TokenManager.extract_token(request, "header")

    assert token is None


def test_extract_token_from_session():
    """Test extracting token from session."""
    request = MagicMock(spec=Request)
    request.session = {"taleemabad_token": "session-token-123"}

    token = TokenManager.extract_token(request, "session")

    assert token == "session-token-123"


def test_extract_token_from_session_missing():
    """Test extracting token when session doesn't have token."""
    request = MagicMock(spec=Request)
    request.session = {}

    token = TokenManager.extract_token(request, "session")

    assert token is None


def test_extract_token_from_cookie():
    """Test extracting token from cookie."""
    request = MagicMock(spec=Request)
    request.cookies = {"access_token": "cookie-token-123"}

    token = TokenManager.extract_token(request, "cookie")

    assert token == "cookie-token-123"


def test_get_refresh_token():
    """Test getting refresh token from cookie."""
    request = MagicMock(spec=Request)
    request.cookies = {"refresh_token": "refresh-token-123"}

    token = TokenManager.get_refresh_token(request)

    assert token == "refresh-token-123"


def test_is_expired_false():
    """Test checking if a non-expired token."""
    # Token that expires far in the future
    current_time = int(time.time())
    future_time = current_time + 3600

    # Simple JWT structure (not properly signed, but works for exp check)
    import json
    import base64

    payload = json.dumps({"exp": future_time}).encode()
    token = f"header.{base64.b64encode(payload).decode()}.signature"

    result = TokenManager.is_expired(token)

    assert result is False


def test_is_expired_true():
    """Test checking if a token is expired."""
    # Token that expired in the past
    current_time = int(time.time())
    past_time = current_time - 3600

    import json
    import base64

    payload = json.dumps({"exp": past_time}).encode()
    token = f"header.{base64.b64encode(payload).decode()}.signature"

    result = TokenManager.is_expired(token)

    assert result is True


def test_is_expired_no_exp_claim():
    """Test checking expiry when token has no exp claim."""
    import json
    import base64

    payload = json.dumps({"sub": "user-123"}).encode()
    token = f"header.{base64.b64encode(payload).decode()}.signature"

    result = TokenManager.is_expired(token)

    assert result is False


def test_is_expired_invalid_token():
    """Test checking expiry with invalid token."""
    result = TokenManager.is_expired("not-a-valid-token")

    assert result is False  # Invalid tokens are not considered expired


def test_decode_claims():
    """Test decoding JWT claims without verification."""
    import json
    import base64

    claims = {"sub": "user-123", "username": "testuser"}
    payload = json.dumps(claims).encode()
    token = f"header.{base64.b64encode(payload).decode()}.signature"

    decoded = TokenManager.decode_claims(token)

    assert decoded["sub"] == "user-123"
    assert decoded["username"] == "testuser"


def test_decode_claims_invalid_token():
    """Test decoding invalid token."""
    decoded = TokenManager.decode_claims("not-a-valid-token")

    assert decoded is None


def test_store_tokens_in_session():
    """Test storing access token in session."""
    request = MagicMock(spec=Request)
    request.session = {}

    TokenManager.store_tokens_in_session(request, "access-token-123")

    assert request.session["taleemabad_token"] == "access-token-123"


def test_store_tokens_in_cookies():
    """Test storing tokens in cookies."""
    response = MagicMock()

    TokenManager.store_tokens_in_cookies(
        response,
        "access-token-123",
        "refresh-token-123",
        3600,
    )

    # Verify set_cookie was called for both tokens
    assert response.set_cookie.call_count == 2

    calls = response.set_cookie.call_args_list
    assert calls[0][0][0] == "access_token"  # First call for access token
    assert calls[1][0][0] == "refresh_token"  # Second call for refresh token
