from functools import wraps
from flask import jsonify, g


def require_user(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not hasattr(g, 'taleemabad_user') or g.taleemabad_user is None:
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated_function
