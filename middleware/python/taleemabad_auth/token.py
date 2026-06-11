"""
Token management utilities.
"""

from typing import Optional
import json
import base64
from jose import jwt
from starlette.requests import Request
from .exceptions import MissingTokenError, InvalidTokenError


class TokenManager:
    """Utilities for token extraction and validation."""

    @staticmethod
    def extract_token(request: Request, token_source: str = "header") -> Optional[str]:
        """
        Extract JWT token from request based on token_source.

        Args:
            request: Starlette Request
            token_source: "header" (Authorization: Bearer), "session", or "cookie"

        Returns:
            Token string or None if not found
        """
        if token_source == "header":
            return TokenManager._extract_from_header(request)
        elif token_source == "session":
            return TokenManager._extract_from_session(request)
        elif token_source == "cookie":
            return TokenManager._extract_from_cookie(request)
        else:
            raise ValueError(f"Invalid token_source: {token_source}")

    @staticmethod
    def _extract_from_header(request: Request) -> Optional[str]:
        """Extract token from Authorization: Bearer <token> header."""
        auth_header = request.headers.get("Authorization", "")

        if not auth_header:
            return None

        parts = auth_header.split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None

        return parts[1]

    @staticmethod
    def _extract_from_session(request: Request) -> Optional[str]:
        """Extract token from session['taleemabad_token']."""
        if not hasattr(request, "session"):
            return None

        return request.session.get("taleemabad_token")

    @staticmethod
    def _extract_from_cookie(request: Request) -> Optional[str]:
        """Extract token from cookie 'access_token'."""
        return request.cookies.get("access_token")

    @staticmethod
    def get_refresh_token(request: Request) -> Optional[str]:
        """
        Get refresh token from HTTP-only cookie.

        Returns:
            Refresh token string or None if not found
        """
        return request.cookies.get("refresh_token")

    @staticmethod
    def is_expired(token: str) -> bool:
        """
        Check if token is expired by decoding exp claim WITHOUT verification.

        This is a quick local check. Real verification happens backend-to-backend.

        Args:
            token: JWT token string

        Returns:
            True if token is expired, False otherwise
        """
        try:
            # Decode without verification (just to read the claims)
            decoded = jwt.get_unverified_claims(token)

            if "exp" not in decoded:
                return False

            import time
            current_time = int(time.time())
            return current_time > decoded["exp"]

        except Exception:
            # If we can't decode, assume it's invalid (not expired)
            return False

    @staticmethod
    def decode_claims(token: str) -> Optional[dict]:
        """
        Decode JWT claims WITHOUT verification.

        Returns:
            Claims dict or None if token is invalid
        """
        try:
            return jwt.get_unverified_claims(token)
        except Exception:
            return None

    @staticmethod
    def store_tokens_in_session(request: Request, access_token: str) -> None:
        """Store access token in session."""
        if hasattr(request, "session"):
            request.session["taleemabad_token"] = access_token

    @staticmethod
    def store_tokens_in_cookies(
        response,
        access_token: str,
        refresh_token: Optional[str] = None,
        expires_in: int = 3600,
    ) -> None:
        """
        Store tokens in cookies.

        Args:
            response: Starlette Response object
            access_token: Access token to store
            refresh_token: Optional refresh token (stored in HTTP-only cookie)
            expires_in: Token expiry time in seconds
        """
        # Store access token in regular cookie (readable by JS)
        response.set_cookie(
            "access_token",
            access_token,
            max_age=expires_in,
            secure=True,
            samesite="Lax",
        )

        # Store refresh token in HTTP-only cookie (not accessible to JS)
        if refresh_token:
            response.set_cookie(
                "refresh_token",
                refresh_token,
                max_age=7 * 24 * 60 * 60,  # 7 days
                secure=True,
                httponly=True,
                samesite="Lax",
            )
