"""
Security helpers for QRL production hardening.

Two responsibilities live here:
  1. Input validation / sanitization for anything that reaches the registry,
     the resolver page, or disk (destination URLs, free-text fields, logo
     uploads).
  2. At-rest encryption for the local JSON stores (registry.json /
     scans.json) using AES-256-GCM, until the real Supabase migration lands.
     Upgraded from an earlier Fernet-based (AES-128-CBC+HMAC) stop-gap on
     2026-08-20 to genuinely match the project's stated AES-256 crypto
     floor. Old Fernet-encrypted files and legacy plaintext files are still
     transparently READ (so no data loss on upgrade) but every SAVE from
     this point forward writes the new AES-256-GCM envelope format.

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
from typing import Optional
from urllib.parse import urlparse

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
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
# At-rest encryption for local JSON stores (AES-256-GCM)
#
# This is still a filesystem-key stop-gap, not a real KMS story: the AES key
# is a local file (or env var) living next to the data it protects. That
# defends against e.g. someone grabbing a stray copy of registry.json/
# scans.json off a backup or a misconfigured static file share without also
# grabbing the key file/env — it does NOT defend against an attacker with
# full filesystem/process access to the server (they can read the key too).
# Real encryption-at-rest with proper key separation/rotation (KMS/HSM)
# belongs to the Supabase migration.
#
# Envelope format (what save_encrypted_json writes, newest first):
#   b"QRLGCM1" + 12-byte nonce + AES-256-GCM ciphertext (tag included)
# Read path also transparently handles, in order:
#   - legacy Fernet ciphertext (AES-128-CBC+HMAC) from the pre-2026-08-20
#     stop-gap, IF a legacy Fernet key file is still present
#   - legacy plaintext JSON (pre-encryption files)
# Every save from this point forward always writes the new AES-256-GCM
# envelope — legacy formats are read-once-then-upgraded.
# ---------------------------------------------------------------------------

_GCM_MAGIC = b"QRLGCM1"
_GCM_NONCE_LEN = 12  # 96-bit nonce, the standard/recommended size for AES-GCM
AES256_KEY_LEN = 32  # 256 bits


def _load_or_create_aes256_key(key_path: str) -> bytes:
    """Returns a raw 32-byte (256-bit) AES key. Prefers QRL_AES256_KEY env
    var (base64-encoded 32 raw bytes) for production; falls back to a local
    key file (generated once, chmod 600 best-effort)."""
    env_key = os.environ.get("QRL_AES256_KEY", "").strip()
    if env_key:
        import base64
        key = base64.b64decode(env_key)
        if len(key) != AES256_KEY_LEN:
            raise ValueError(
                f"QRL_AES256_KEY must decode to exactly {AES256_KEY_LEN} bytes "
                f"(got {len(key)}). Generate one with: "
                f"python -c \"import os,base64;print(base64.b64encode(os.urandom(32)).decode())\""
            )
        return key

    aes_key_path = key_path + ".aes256"
    if os.path.exists(aes_key_path):
        with open(aes_key_path, "rb") as f:
            key = f.read()
        if len(key) != AES256_KEY_LEN:
            raise ValueError(f"corrupt AES-256 key file at {aes_key_path}: expected 32 bytes, got {len(key)}")
        return key

    key = os.urandom(AES256_KEY_LEN)
    with open(aes_key_path, "wb") as f:
        f.write(key)
    try:
        os.chmod(aes_key_path, 0o600)
    except OSError:
        pass  # best-effort; not all filesystems support chmod (e.g. some CI/Windows)
    return key


def _load_legacy_fernet_key(key_path: str) -> Optional["Fernet"]:
    """Only used for reading old-format files during the upgrade window.
    Never used to write. Returns None if no legacy key material exists."""
    env_key = os.environ.get("QRL_FERNET_KEY", "").strip()
    if env_key:
        return Fernet(env_key.encode() if isinstance(env_key, str) else env_key)
    if os.path.exists(key_path):
        with open(key_path, "rb") as f:
            key = f.read().strip()
        try:
            return Fernet(key)
        except Exception:
            return None
    return None


def load_encrypted_json(path: str, key_path: str, default):
    """Load a JSON document encrypted at rest. If the file doesn't exist
    yet, returns `default`. Handles three formats transparently, newest
    first: current AES-256-GCM envelope, legacy Fernet ciphertext, legacy
    plaintext JSON. Whatever format is read, the caller's next
    save_encrypted_json() call rewrites it in the current AES-256-GCM
    format."""
    if not os.path.exists(path):
        return default
    with open(path, "rb") as f:
        raw = f.read()
    if not raw:
        return default

    if raw.startswith(_GCM_MAGIC):
        key = _load_or_create_aes256_key(key_path)
        nonce = raw[len(_GCM_MAGIC):len(_GCM_MAGIC) + _GCM_NONCE_LEN]
        ciphertext = raw[len(_GCM_MAGIC) + _GCM_NONCE_LEN:]
        aesgcm = AESGCM(key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return json.loads(plaintext)

    # Not our current envelope -- try legacy Fernet, then legacy plaintext.
    fernet = _load_legacy_fernet_key(key_path)
    if fernet is not None:
        try:
            plaintext = fernet.decrypt(raw)
            return json.loads(plaintext)
        except InvalidToken:
            pass  # fall through to plaintext attempt

    # Legacy plaintext (from before any encryption stop-gap existed).
    return json.loads(raw)


def save_encrypted_json(path: str, key_path: str, data) -> None:
    """Always writes the current AES-256-GCM envelope format, regardless of
    what format the data was previously stored in."""
    key = _load_or_create_aes256_key(key_path)
    raw = json.dumps(data, indent=2).encode()
    nonce = os.urandom(_GCM_NONCE_LEN)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, raw, None)
    with open(path, "wb") as f:
        f.write(_GCM_MAGIC + nonce + ciphertext)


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
