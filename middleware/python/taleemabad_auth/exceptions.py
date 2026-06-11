"""
Custom exceptions for Taleemabad auth.
"""


class AuthError(Exception):
    """Base exception for all auth-related errors."""
    pass


class TokenExpiredError(AuthError):
    """Token has expired."""
    pass


class InvalidTokenError(AuthError):
    """Token is invalid (malformed, signature invalid, etc.)."""
    pass


class UnauthorizedError(AuthError):
    """Credentials are invalid or missing."""
    pass


class MissingTokenError(AuthError):
    """No token found in request."""
    pass


class HookNotRegisteredError(AuthError):
    """Requested hook is not registered."""
    pass


class SyncError(AuthError):
    """Error syncing user profile with Taleemabad."""
    pass


class ServiceError(AuthError):
    """Error communicating with Taleemabad service."""
    pass
