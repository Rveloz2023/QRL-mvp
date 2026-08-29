"""
Persistent image storage for QRL -- fixes a real, previously-flagged gap:
QR-with-logo images (and, as of this module, member photos) were stored
ONLY in an in-memory Python dict (`_images = {}` in app.py), meaning they
were silently lost on every server restart and never shared across
multiple Cloud Run instances. This is the same statelessness class of bug
that QRL_ISSUER_PRIVATE_KEY (registry.py) and QRL_AES256_KEY (security.py)
were built to fix earlier this session -- this module closes the gap for
image data specifically.

Storage follows the exact same pattern as registry.py/accounts.py:
Supabase when configured, local AES-256-GCM-encrypted JSON otherwise (the
image bytes are base64-encoded to fit the JSON/text-column storage model
already used everywhere else in this codebase, rather than introducing a
new binary-storage mechanism or a Supabase Storage bucket dependency).

Keys are namespaced by kind, e.g. "qr:<code_id>" for the generated QR
image, "photo:<code_id>" for a member's identity photo -- callers should
use these prefixes consistently so the same store can hold multiple kinds
of image without collision.
"""
from __future__ import annotations

import base64
import logging
from typing import Optional

import requests

from . import supabase_store
from . import security

_log = logging.getLogger(__name__)


class ImageStore:
    def __init__(self, store_path: str = "images.json", key_path: str = "images.json.key"):
        self.store_path = store_path
        self.key_path = key_path
        self._use_supabase = supabase_store.is_configured()
        self._store = self._load_store()

    def _load_store(self) -> dict:
        if self._use_supabase:
            try:
                rows = supabase_store.select_all("images")
                return {row["image_key"]: row["data_base64"] for row in rows}
            except requests.exceptions.HTTPError as e:
                # A missing 'images' table (schema migration not yet applied
                # to this Supabase project) must NOT crash the entire app on
                # startup -- this happened for real on 2026-08-29: every
                # gunicorn worker crash-looped and the whole site went down
                # (Service Unavailable) because this constructor runs at
                # app.py's module level, before any request is even served.
                # Degrade gracefully instead: log loudly so it's not
                # silently ignored, and start with an empty store. Once the
                # migration is applied (ALTER/CREATE via schema.sql), a
                # normal restart picks it up correctly -- nothing else
                # changes. Only swallow 404 specifically; any other HTTP
                # error (401 wrong key, 500 Supabase outage, etc.) still
                # raises, since those indicate a real problem worth
                # crash-looping loudly over, not silently degrading past.
                if e.response is not None and e.response.status_code == 404:
                    _log.warning(
                        "ImageStore: 'images' table not found in Supabase (404) -- "
                        "starting with an EMPTY image store instead of crashing. "
                        "Run supabase/schema.sql (e.g. via run_schema.py) against "
                        "this project to fix this properly; until then, QR/photo "
                        "images will not persist across restarts."
                    )
                    return {}
                raise
        return security.load_encrypted_json(self.store_path, self.key_path, default={})

    def _persist_key(self, key: str) -> None:
        if self._use_supabase:
            try:
                supabase_store.upsert("images", {"image_key": key, "data_base64": self._store[key]},
                                       on_conflict="image_key")
            except requests.exceptions.HTTPError as e:
                # Same rationale as _load_store()'s 404 handling: don't fail
                # an entire issuance request just because the images table
                # migration hasn't been applied yet. The image simply won't
                # persist to Supabase this time (it stays in this process's
                # in-memory self._store for its own lifetime, so it still
                # works until the next restart) -- degraded, not broken.
                if e.response is not None and e.response.status_code == 404:
                    _log.warning(
                        "ImageStore: could not persist image '%s' -- 'images' table "
                        "not found in Supabase (404). Run supabase/schema.sql to fix "
                        "this properly; this image will not survive a restart until then.",
                        key,
                    )
                    return
                raise
        else:
            security.save_encrypted_json(self.store_path, self.key_path, self._store)

    def save(self, key: str, image_bytes: bytes) -> None:
        self._store[key] = base64.b64encode(image_bytes).decode("ascii")
        self._persist_key(key)

    def get(self, key: str) -> Optional[bytes]:
        b64 = self._store.get(key)
        if b64 is None:
            return None
        return base64.b64decode(b64)

    def exists(self, key: str) -> bool:
        return key in self._store

    def delete(self, key: str) -> bool:
        """Removes a stored image. Not currently called anywhere in the
        app, but provided for completeness (e.g., a future 'delete my
        photo' admin action) -- untested by omission is worse than
        available-but-unused."""
        if key not in self._store:
            return False
        del self._store[key]
        if self._use_supabase:
            supabase_store.upsert("images", {"image_key": key, "data_base64": None}, on_conflict="image_key")
            # NOTE: this leaves a null-data row rather than a true DELETE,
            # since supabase_store.py only exposes upsert/insert/select_all,
            # not a delete primitive, as of this module. Acceptable for now
            # since nothing currently calls delete(); revisit if/when a
            # real delete use case exists.
        else:
            security.save_encrypted_json(self.store_path, self.key_path, self._store)
        return True
