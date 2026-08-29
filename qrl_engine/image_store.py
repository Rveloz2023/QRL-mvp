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
from typing import Optional

from . import supabase_store
from . import security


class ImageStore:
    def __init__(self, store_path: str = "images.json", key_path: str = "images.json.key"):
        self.store_path = store_path
        self.key_path = key_path
        self._use_supabase = supabase_store.is_configured()
        self._store = self._load_store()

    def _load_store(self) -> dict:
        if self._use_supabase:
            rows = supabase_store.select_all("images")
            return {row["image_key"]: row["data_base64"] for row in rows}
        return security.load_encrypted_json(self.store_path, self.key_path, default={})

    def _persist_key(self, key: str) -> None:
        if self._use_supabase:
            supabase_store.upsert("images", {"image_key": key, "data_base64": self._store[key]},
                                   on_conflict="image_key")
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
