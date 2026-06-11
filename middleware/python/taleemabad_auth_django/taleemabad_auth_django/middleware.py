import json
from django.http import HttpRequest
from django.utils.deprecation import MiddlewareMixin
from .client import TaleebabadAuthClient
from .hooks import HookRegistry
from .models import TokenClaims


class TaleebabadMiddleware(MiddlewareMixin):
    def __init__(self, get_response, client: TaleebabadAuthClient, hooks: HookRegistry, token_source: str = "session"):
        self.get_response = get_response
        self.client = client
        self.hooks = hooks
        self.token_source = token_source

    def process_request(self, request: HttpRequest):
        try:
            # Extract token
            token = self._extract_token(request)

            if not token:
                return None

            # Verify token
            verify_response = self.client.verify_token(token)

            if not verify_response.valid or not verify_response.user:
                return None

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

            # Attach user and claims to request
            request.taleemabad_user = user
            request.taleemabad_claims = claims

        except Exception as e:
            print(f"Taleemabad middleware error: {str(e)}")

        return None

    def _extract_token(self, request: HttpRequest) -> str | None:
        if self.token_source == "header":
            auth_header = request.META.get('HTTP_AUTHORIZATION', '')
            if auth_header.startswith('Bearer '):
                return auth_header[7:]
            return None

        if self.token_source == "cookie":
            return request.COOKIES.get('taleemabad_token')

        # Default to session
        if hasattr(request, 'session'):
            return request.session.get('taleemabad_token')

        return None
