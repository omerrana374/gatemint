"""
Hook registry for client-defined callbacks.
"""

from typing import Callable, Dict, Any, Optional
from .exceptions import HookNotRegisteredError


class HookRegistry:
    """
    Registry for client-defined hooks.

    Clients register hooks to provide custom behavior:
    - enrich_user_claims(user_id) → dict: fetch custom fields from client's DB
    - on_user_verified(user, claims) → None: optional callback after verification
    """

    def __init__(self):
        self._hooks: Dict[str, Callable] = {}

    def register_hook(self, name: str) -> Callable:
        """
        Decorator to register a hook.

        Usage:
            @hooks.register_hook("enrich_user_claims")
            async def enrich(user_id: str) -> dict:
                return {"role": "teacher"}
        """
        def decorator(func: Callable) -> Callable:
            self._hooks[name] = func
            return func
        return decorator

    async def call_hook(self, name: str, *args, **kwargs) -> Any:
        """
        Call a registered hook.

        If hook is not registered, returns default value based on hook name.
        Supports both sync and async functions.
        """
        if name not in self._hooks:
            return self._default_hook_response(name)

        hook = self._hooks[name]

        # Handle both async and sync functions
        if hasattr(hook, "__await__"):
            return await hook(*args, **kwargs)
        else:
            # Check if it's a coroutine function
            import inspect
            if inspect.iscoroutinefunction(hook):
                return await hook(*args, **kwargs)
            else:
                return hook(*args, **kwargs)

    def _default_hook_response(self, name: str) -> Any:
        """Return default response if hook is not registered."""
        if name == "enrich_user_claims":
            return {}  # Empty custom fields
        elif name == "on_user_verified":
            return None  # No-op callback
        else:
            raise HookNotRegisteredError(f"Hook '{name}' not registered")

    def has_hook(self, name: str) -> bool:
        """Check if a hook is registered."""
        return name in self._hooks

    def is_hook_registered(self, name: str) -> bool:
        """Alias for has_hook."""
        return self.has_hook(name)
