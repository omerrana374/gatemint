"""
Tests for HookRegistry.
"""

import pytest
from taleemabad_auth import HookRegistry


@pytest.mark.asyncio
async def test_register_and_call_async_hook():
    """Test registering and calling an async hook."""
    hooks = HookRegistry()

    @hooks.register_hook("enrich_user_claims")
    async def enrich(user_id: str) -> dict:
        return {"role": "teacher", "org_id": "org-123"}

    result = await hooks.call_hook("enrich_user_claims", "user-123")

    assert result["role"] == "teacher"
    assert result["org_id"] == "org-123"


def test_register_and_call_sync_hook():
    """Test registering and calling a sync hook."""
    hooks = HookRegistry()

    @hooks.register_hook("on_user_verified")
    def on_verified(user, claims):
        return f"User {user.username} verified"

    result = hooks.call_hook("on_user_verified", "user-obj", "claims-obj")

    assert result == "User user-obj verified"


@pytest.mark.asyncio
async def test_missing_hook_returns_default():
    """Test that missing hooks return sensible defaults."""
    hooks = HookRegistry()

    # enrich_user_claims should return empty dict if not registered
    result = await hooks.call_hook("enrich_user_claims", "user-123")
    assert result == {}


@pytest.mark.asyncio
async def test_has_hook():
    """Test checking if hook is registered."""
    hooks = HookRegistry()

    @hooks.register_hook("enrich_user_claims")
    async def enrich(user_id: str) -> dict:
        return {}

    assert hooks.has_hook("enrich_user_claims") is True
    assert hooks.has_hook("on_user_verified") is False


def test_hook_decorator_returns_function():
    """Test that hook decorator returns the original function."""
    hooks = HookRegistry()

    async def my_hook(user_id: str) -> dict:
        return {"data": user_id}

    decorated = hooks.register_hook("test")(my_hook)

    assert decorated is my_hook


@pytest.mark.asyncio
async def test_multiple_hooks():
    """Test registering multiple hooks."""
    hooks = HookRegistry()

    @hooks.register_hook("enrich_user_claims")
    async def enrich(user_id: str) -> dict:
        return {"role": "teacher"}

    @hooks.register_hook("on_user_verified")
    async def on_verified(user, claims):
        return "verified"

    result1 = await hooks.call_hook("enrich_user_claims", "user-123")
    result2 = await hooks.call_hook("on_user_verified", "user", "claims")

    assert result1 == {"role": "teacher"}
    assert result2 == "verified"
