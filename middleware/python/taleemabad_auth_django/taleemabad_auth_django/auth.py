from .client import TaleebabadAuthClient
from .hooks import HookRegistry
from .middleware import TaleebabadMiddleware
from .models import AuthConfig


class TaleebabadAuth:
    def __init__(
        self,
        auth_service_url: str,
        client_id: str,
        client_secret: str,
        token_source: str = "session",
        timeout: int = 10,
    ):
        if not client_id or not client_secret or not auth_service_url:
            raise ValueError("client_id, client_secret, and auth_service_url are required")

        self.config = AuthConfig(
            auth_service_url=auth_service_url,
            client_id=client_id,
            client_secret=client_secret,
            token_source=token_source,
            timeout=timeout,
        )

        self.client = TaleebabadAuthClient(
            auth_service_url, client_id, client_secret, timeout
        )
        self.hooks = HookRegistry()
        self.middleware = None

    def register_hook(self, name: str, callback):
        self.hooks.register(name, callback)
        return self

    def get_middleware(self):
        if self.middleware is None:
            self.middleware = lambda get_response: TaleebabadMiddleware(
                get_response,
                self.client,
                self.hooks,
                self.config.token_source,
            )
        return self.middleware

    def logout(self, request, token: str = None):
        if token is None:
            # Try to get token from session
            if hasattr(request, 'session'):
                token = request.session.get('taleemabad_token')

        if token:
            self.client.logout(token)

        # Clear session
        if hasattr(request, 'session') and 'taleemabad_token' in request.session:
            del request.session['taleemabad_token']

        return {"message": "logged out"}
