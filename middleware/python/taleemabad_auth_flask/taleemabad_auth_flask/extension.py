from flask import Flask, g, request
from .client import TaleebabadAuthClient
from .hooks import HookRegistry
from .models import TokenClaims


class TaleebabadFlaskExtension:
    def __init__(self, app: Flask = None, auth=None):
        self.app = app
        self.auth = auth
        if app is not None:
            self.init_app(app, auth)

    def init_app(self, app: Flask, auth=None):
        if auth is None:
            raise ValueError("auth parameter is required")

        self.auth = auth
        self.client = auth.client
        self.hooks = auth.hooks

        @app.before_request
        def before_request():
            try:
                # Extract token
                token = self._extract_token()

                if not token:
                    g.taleemabad_user = None
                    g.taleemabad_claims = None
                    return

                # Verify token
                verify_response = self.client.verify_token(token)

                if not verify_response.valid or not verify_response.user:
                    g.taleemabad_user = None
                    g.taleemabad_claims = None
                    return

                user = verify_response.user
                expires_at = verify_response.expires_at or 3600

                # Call enrichment hook
                custom_fields = self.hooks.call('enrich_user_claims', user.id)
                if custom_fields is None:
                    custom_fields = {}

                # Sync enriched data (non-fatal)
                try:
                    self.client.sync_user_profile(user.id, custom_fields)
                except Exception as e:
                    print(f"Failed to sync user profile: {str(e)}")

                # Create claims
                claims = TokenClaims(
                    user=user,
                    custom_fields=custom_fields,
                    expires_at=expires_at,
                )

                # Call on_user_verified hook
                try:
                    self.hooks.call('on_user_verified', user, claims)
                except Exception as e:
                    print(f"on_user_verified hook failed: {str(e)}")

                # Attach user and claims to g
                g.taleemabad_user = user
                g.taleemabad_claims = claims

            except Exception as e:
                print(f"Taleemabad extension error: {str(e)}")
                g.taleemabad_user = None
                g.taleemabad_claims = None

    def _extract_token(self) -> str | None:
        token_source = self.auth.config.token_source

        if token_source == "header":
            auth_header = request.headers.get('Authorization', '')
            if auth_header.startswith('Bearer '):
                return auth_header[7:]
            return None

        if token_source == "cookie":
            return request.cookies.get('taleemabad_token')

        # Default to session
        from flask import session
        return session.get('taleemabad_token')
