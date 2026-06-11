import requests
import base64
from typing import Optional
from .models import AuthUser, VerifyTokenResponse, SyncUserProfileResponse


class TaleebabadAuthClient:
    def __init__(self, base_url: str, client_id: str, client_secret: str, timeout: int = 10):
        self.base_url = base_url.rstrip('/')
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout = timeout

    def _get_basic_auth_header(self) -> str:
        credentials = f"{self.client_id}:{self.client_secret}"
        encoded = base64.b64encode(credentials.encode()).decode()
        return f"Basic {encoded}"

    def verify_token(self, token: str) -> VerifyTokenResponse:
        try:
            response = requests.post(
                f"{self.base_url}/api/verify-token",
                json={"token": token},
                headers={
                    "Content-Type": "application/json",
                    "Authorization": self._get_basic_auth_header(),
                },
                timeout=self.timeout,
            )
            data = response.json()
            return VerifyTokenResponse(**data)
        except Exception as e:
            return VerifyTokenResponse(valid=False, error=f"Failed to verify token: {str(e)}")

    def sync_user_profile(self, user_id: str, custom_fields: dict) -> SyncUserProfileResponse:
        try:
            response = requests.post(
                f"{self.base_url}/api/sync-user-profile",
                json={
                    "user_id": user_id,
                    "custom_fields": custom_fields,
                },
                headers={
                    "Content-Type": "application/json",
                    "Authorization": self._get_basic_auth_header(),
                },
                timeout=self.timeout,
            )
            data = response.json()
            return SyncUserProfileResponse(**data)
        except Exception as e:
            return SyncUserProfileResponse(success=False, error=f"Failed to sync profile: {str(e)}")

    def logout(self, token: str) -> SyncUserProfileResponse:
        try:
            response = requests.post(
                f"{self.base_url}/api/logout",
                json={"token": token},
                headers={
                    "Content-Type": "application/json",
                    "Authorization": self._get_basic_auth_header(),
                },
                timeout=self.timeout,
            )
            if response.ok:
                return SyncUserProfileResponse(success=True)
            return SyncUserProfileResponse(success=False, error=f"HTTP {response.status_code}")
        except Exception as e:
            return SyncUserProfileResponse(success=False, error=f"Failed to logout: {str(e)}")
