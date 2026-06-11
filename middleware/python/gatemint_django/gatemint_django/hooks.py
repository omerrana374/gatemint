import inspect
from typing import Any, Callable, Optional


class HookRegistry:
    def __init__(self):
        self._hooks = {}

    def register(self, name: str, callback: Callable) -> None:
        self._hooks[name] = callback

    def call(self, name: str, *args, **kwargs) -> Any:
        hook = self._hooks.get(name)

        if hook is None:
            if name == 'enrich_user_claims':
                return {}
            return None

        try:
            if inspect.iscoroutinefunction(hook):
                raise RuntimeError(f"Hook {name} is async but Django middleware is sync. Use sync functions.")
            return hook(*args, **kwargs)
        except Exception as e:
            print(f"Hook {name} failed: {str(e)}")
            return None

    def has(self, name: str) -> bool:
        return name in self._hooks
