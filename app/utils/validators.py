import ipaddress
import os
import re
import uuid

try:
    from werkzeug.utils import secure_filename
except ImportError:
    def secure_filename(filename: str) -> str:
        base = os.path.basename(filename or "")
        return re.sub(r"[^a-zA-Z0-9._-]", "_", base).strip("._") or "upload.log"


USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def validate_registration(username: str, email: str, password: str) -> str | None:
    if not USERNAME_RE.match(username or ""):
        return "Username must be 3-32 characters (letters, numbers, _, ., -)."
    if not EMAIL_RE.match(email or ""):
        return "Please enter a valid email address."
    if not password or len(password) < 8:
        return "Password must be at least 8 characters long."
    return None


def validate_ip_address(raw_ip: str) -> bool:
    try:
        ipaddress.ip_address((raw_ip or "").strip())
        return True
    except ValueError:
        return False


def validate_upload(filename: str, size_bytes: int, allowed_exts: set[str], max_bytes: int) -> str | None:
    if not filename or "." not in filename:
        return "Uploaded file must have a valid extension (.csv, .json, .log, .txt)."
    ext = filename.rsplit(".", 1)[1].lower()
    if ext not in allowed_exts:
        return f"Unsupported file format '.{ext}'. Allowed: {', '.join(sorted(allowed_exts))}."
    if size_bytes <= 0:
        return "Uploaded file is empty."
    if size_bytes > max_bytes:
        return f"File exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB."
    return None


def safe_upload_names(original_filename: str) -> tuple[str, str, str]:
    clean = secure_filename(original_filename or "upload.log")
    if not clean:
        clean = "upload.log"
    ext = clean.rsplit(".", 1)[1].lower() if "." in clean else "log"
    stored = f"{uuid.uuid4().hex}.{ext}"
    return clean[:180], stored, ext
