from flask import Flask
from .client import TaleebabadAuthClient
from .hooks import HookRegistry
from .extension import TaleebabadFlaskExtension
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
        self.extension = None

    def register_hook(self, name: str, callback):
        self.hooks.register(name, callback)
        return self

    def init_app(self, app: Flask):
        self.extension = TaleebabadFlaskExtension(app, self)
        return self

    def logout(self, token: str = None):
        from flask import session

        if token is None:
            token = session.get('taleemabad_token')

        if token:
            self.client.logout(token)

        # Clear session
        if 'taleemabad_token' in session:
            del session['taleemabad_token']

        return {"message": "logged out"}
