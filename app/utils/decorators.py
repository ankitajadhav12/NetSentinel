from functools import wraps
from flask import abort, jsonify, request
from flask_login import current_user


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required"}), 401
            abort(401)
        if not getattr(current_user, "is_admin", lambda: False)():
            if request.path.startswith("/api/"):
                return jsonify({"error": "Administrator privileges required"}), 403
            abort(403)
        return fn(*args, **kwargs)

    return wrapper
