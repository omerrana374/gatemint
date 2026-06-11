class AuthError(Exception):
    pass


class TokenExpiredError(AuthError):
    pass


class InvalidTokenError(AuthError):
    pass


class UnauthorizedError(AuthError):
    pass


class MissingTokenError(AuthError):
    pass


class HookNotRegisteredError(AuthError):
    pass
