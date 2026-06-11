from functools import wraps
from django.http import JsonResponse


def require_user(view_func):
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if not hasattr(request, 'taleemabad_user') or request.taleemabad_user is None:
            return JsonResponse({"error": "Unauthorized"}, status=401)
        return view_func(request, *args, **kwargs)
    return wrapper
