"""
Security helpers for QRL production hardening.

Two responsibilities live here:
  1. Input validation / sanitization for anything that reaches the registry,
     the resolver page, or disk (destination URLs, free-text fields, logo
     uploads).
  2. A best-effort at-rest encryption stop-gap for the local JSON stores
     (registry.json / scans.json) using Fernet symmetric encryption, until
     the real Supabase migration lands.

Nothing here is meant to be a long-term substitute for a real KMS-backed
encryption story — see the module docstring notes on that near the bottom.
"""
from __future__ import annotations

import hmac
import io
import json
import os
import re
import secrets
import sys
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from PIL import Image


# ---------------------------------------------------------------------------
# Input validation / sanitization
# ---------------------------------------------------------------------------

class ValidationError(ValueError):
    """Raised when user-supplied input fails validation. Callers should
    catch this and turn it into a 400 response with str(e) as the message."""


ALLOWED_URL_SCHEMES = {"http", "https"}
_DANGEROUS_SCHEME_PREFIXES = ("javascript:", "data:", "file:", "vbscript:", "about:")

# Strip C0/C1 control characters (but keep normal whitespace out too via .strip()).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

MAX_ENTITY_LEN = 120
MAX_CONTACT_LEN = 200
MAX_DESTINATION_LEN = 2048
MAX_GENERIC_TEXT_LEN = 500
MAX_CODE_LEN = 16
MAX_CHALLENGE_ID_LEN = 64
MAX_ACTION_LEN = 100
# The authenticate-protocol challenge token (registry.py: _challenge_token)
# is an HMAC-signed blob, longer than the short KYC challenge_id above --
# generous headroom over the ~165-char tokens actually produced today so a
# future field addition to the signed body doesn't need this bumped too.
MAX_CHALLENGE_TOKEN_LEN = 512

MAX_LOGO_BYTES = 5 * 1024 * 1024  # 5MB
ALLOWED_LOGO_CONTENT_TYPES = {"image/png", "image/jpeg", "image/jpg"}
ALLOWED_LOGO_PIL_FORMATS = {"PNG", "JPEG"}

ALLOWED_USAGE_MODES = {"authenticate", "authorize", "verify"}
ALLOWED_ASSURANCE_TIERS = {"Authentic", "Trusted", "Certified"}


def sanitize_text(value, max_len=MAX_GENERIC_TEXT_LEN, field="field", required=False):
    """Strip control characters and surrounding whitespace, enforce a length
    cap. Raises ValidationError if required-but-empty or too long."""
    if value is None:
        value = ""
    value = str(value)
    value = _CONTROL_CHARS_RE.sub("", value).strip()
    if required and not value:
        raise ValidationError(f"{field} is required.")
    if len(value) > max_len:
        raise ValidationError(f"{field} is too long (max {max_len} characters).")
    return value


def validate_destination_url(url) -> str:
    """Validate a destination URL. Must be a well-formed http:// or https://
    URL with a host. Explicitly rejects javascript:, data:, file:, vbscript:,
    about: and any other non-http(s) scheme — these are the classic
    open-redirect / stored-XSS vectors for a "scan this code -> go here"
    product like QRL."""
    url = sanitize_text(url, MAX_DESTINATION_LEN, "destination", required=True)
    lowered = url.lower()
    for bad in _DANGEROUS_SCHEME_PREFIXES:
        if lowered.startswith(bad):
            raise ValidationError(f"destination scheme '{bad.rstrip(':')}' is not allowed.")
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        raise ValidationError(
            f"destination must be an http:// or https:// URL (got scheme '{scheme or 'none'}')."
        )
    if not parsed.netloc:
        raise ValidationError("destination must include a valid host.")
    return url


def validate_usage_modes(modes) -> list:
    if isinstance(modes, str):
        modes = [m.strip() for m in modes.split(",") if m.strip()]
    modes = [m for m in (modes or []) if m in ALLOWED_USAGE_MODES]
    return modes or ["verify"]


MAX_AUTHORIZED_ACTIONS = 20


def validate_authorized_actions(actions) -> list:
    """Sanitize the scope list for the authorize() protocol. Unlike
    validate_usage_modes, this is intentionally NOT restricted to a fixed
    allowlist -- the whole point is that each issuer defines their own
    action vocabulary ("entry", "payment", "access:door-3", ...). Still
    length- and count-capped, and control characters stripped, same as any
    other free text that ends up in a signed record."""
    if isinstance(actions, str):
        actions = [a.strip() for a in actions.split(",") if a.strip()]
    out = []
    for a in (actions or [])[:MAX_AUTHORIZED_ACTIONS]:
        a = sanitize_text(a, MAX_ACTION_LEN, "authorized action")
        if a:
            out.append(a)
    return out


def validate_assurance(tier) -> str:
    tier = sanitize_text(tier, 40, "assurance")
    return tier if tier in ALLOWED_ASSURANCE_TIERS else "Authentic"


def validate_logo_file(file_storage):
    """Validate an uploaded logo file. Returns a PIL Image (RGBA) if a file
    was provided and is valid, or None if no file was provided. Raises
    ValidationError for anything that fails validation: oversized upload,
    disallowed declared content-type, or bytes that don't actually decode
    as a real PNG/JPEG image (protects against an attacker uploading e.g.
    an SVG/HTML/polyglot file with a spoofed .png extension/content-type)."""
    if file_storage is None or not getattr(file_storage, "filename", ""):
        return None

    content_type = (getattr(file_storage, "mimetype", "") or "").lower()
    if content_type and content_type not in ALLOWED_LOGO_CONTENT_TYPES:
        raise ValidationError(
            f"logo content-type '{content_type}' is not allowed (png/jpeg only)."
        )

    data = file_storage.read(MAX_LOGO_BYTES + 1)
    if not data:
        raise ValidationError("logo file is empty.")
    if len(data) > MAX_LOGO_BYTES:
        raise ValidationError(f"logo file exceeds the {MAX_LOGO_BYTES // (1024 * 1024)}MB limit.")

    try:
        probe = Image.open(io.BytesIO(data))
        probe.verify()  # raises if the bytes are not a genuine, decodable image
    except Exception as e:
        raise ValidationError("logo file is not a valid image.") from e

    fmt = (probe.format or "").upper()
    if fmt not in ALLOWED_LOGO_PIL_FORMATS:
        raise ValidationError(f"logo image format '{fmt}' is not allowed (PNG/JPEG only).")

    # .verify() leaves the Image object unusable for further ops; reopen
    # from the already-validated bytes to get a usable image.
    img = Image.open(io.BytesIO(data)).convert("RGBA")
    return img


# ---------------------------------------------------------------------------
# At-rest encryption stop-gap for local JSON stores
#
# This is a stop-gap, not a real KMS story: the Fernet key is a local file
# living next to the data it protects. That defends against e.g. someone
# grabbing a stray copy of registry.json/scans.json off a backup or a
# misconfigured static file share without also grabbing the key file — it
# does NOT defend against an attacker with full filesystem access to the
# server (they can read the key file too). Real encryption-at-rest with
# proper key separation/rotation belongs to the Supabase migration.
# ---------------------------------------------------------------------------

def _load_or_create_fernet_key(key_path: str) -> Fernet:
    # SECURITY: Check for env-var-backed key first (better for production).
    # If QRL_FERNET_KEY env var is set, use it directly (no filesystem key file needed).
    env_key = os.environ.get("QRL_FERNET_KEY", "").strip()
    if env_key:
        return Fernet(env_key.encode() if isinstance(env_key, str) else env_key)

    # Fall back to file-based key (warning: not ideal for production).
    if os.path.exists(key_path):
        with open(key_path, "rb") as f:
            key = f.read().strip()
    else:
        key = Fernet.generate_key()
        with open(key_path, "wb") as f:
            f.write(key)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass  # best-effort; not all filesystems support chmod (e.g. some CI/Windows)
    return Fernet(key)


def load_encrypted_json(path: str, key_path: str, default):
    """Load a JSON document that is encrypted at rest with Fernet. If the
    file doesn't exist yet, returns `default`. Transparently reads a legacy
    plaintext JSON file (from before this stop-gap existed) so upgrades
    don't lose data — the next save_encrypted_json() call rewrites it
    encrypted."""
    if not os.path.exists(path):
        return default
    fernet = _load_or_create_fernet_key(key_path)
    with open(path, "rb") as f:
        raw = f.read()
    if not raw:
        return default
    try:
        plaintext = fernet.decrypt(raw)
        return json.loads(plaintext)
    except InvalidToken:
        # Legacy plaintext (or foreign-key-encrypted) file. Best-effort parse
        # as plain JSON; caller's next save will re-encrypt it going forward.
        return json.loads(raw)


def save_encrypted_json(path: str, key_path: str, data) -> None:
    fernet = _load_or_create_fernet_key(key_path)
    raw = json.dumps(data, indent=2).encode()
    with open(path, "wb") as f:
        f.write(fernet.encrypt(raw))


# ---------------------------------------------------------------------------
# Admin authentication for founder-only routes (/dashboard, revocation)
#
# Previously /dashboard and /api/revoke had NO authentication at all -- a
# real, flagged gap (anyone who found the URL could see every registrant's
# masked contact info and revoke live credentials). This is a minimal,
# dependency-free HTTP Basic Auth gate. It is intentionally simple: for a
# single-founder MVP this is proportionate; a real multi-admin deployment
# should replace it with proper session-based auth + roles, likely as part
# of the Supabase migration (Supabase Auth).
#
# Credentials come from env vars ADMIN_USER / ADMIN_PASSWORD. If
# ADMIN_PASSWORD isn't set (e.g. first local run), a random one is generated
# for this process's lifetime and printed loudly to stdout/stderr so it's
# visible in the server log -- NOT silently defaulted to something guessable
# like "admin/admin".
# ---------------------------------------------------------------------------

ADMIN_USER_ENV = "ADMIN_USER"
ADMIN_PASSWORD_ENV = "ADMIN_PASSWORD"

_generated_admin_password = None  # cached so repeated calls in one process are stable


def get_admin_credentials():
    """Returns (username, password). Reads from env vars; generates and
    loudly prints a random password once per process if ADMIN_PASSWORD is
    unset, rather than defaulting to a guessable value."""
    global _generated_admin_password
    user = os.environ.get(ADMIN_USER_ENV, "admin")
    password = os.environ.get(ADMIN_PASSWORD_ENV)
    if password:
        return user, password
    if _generated_admin_password is None:
        _generated_admin_password = secrets.token_urlsafe(12)
        banner = (
            "\n" + "=" * 64 +
            "\nQRL ADMIN CREDENTIALS (no ADMIN_PASSWORD env var set)\n"
            f"  user:     {user}\n"
            f"  password: {_generated_admin_password}\n"
            "This password is generated fresh each process start and will\n"
            "change on restart. Set ADMIN_USER / ADMIN_PASSWORD env vars for\n"
            "a stable login in any deployment that isn't a throwaway local run.\n"
            + "=" * 64 + "\n"
        )
        print(banner, file=sys.stderr)
    return user, _generated_admin_password


def check_admin_auth(auth) -> bool:
    """auth is a werkzeug Authorization object (request.authorization) or
    None. Uses constant-time comparison to avoid timing side-channels on
    the credential check."""
    if auth is None or not auth.username or auth.password is None:
        return False
    expected_user, expected_password = get_admin_credentials()
    user_ok = hmac.compare_digest(auth.username, expected_user)
    pass_ok = hmac.compare_digest(auth.password, expected_password)
    return user_ok and pass_ok
