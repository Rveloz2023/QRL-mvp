"""
QRL issuing registry — Phase 1 MVP.
Signed governing records (Ed25519), three usage verbs, real-time revocation.
Local JSON store for the MVP; swap for Postgres/Supabase behind the same interface.
"""
from __future__ import annotations
import json, os, time, uuid
from dataclasses import dataclass
from typing import Optional
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from . import security
from . import supabase_store

RESOLVER_BASE = "https://res.qrl.example/c/"


@dataclass
class VerifyResult:
    ok: bool
    reason: str
    entity: Optional[str] = None
    destination: Optional[str] = None
    usage_modes: Optional[list] = None
    assurance: Optional[str] = None
    status: Optional[str] = None


def _canonical(record: dict) -> bytes:
    payload = {k: v for k, v in record.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


class Registry:
    def __init__(self, store_path: str = "registry.json", key_path: str = "issuer_key.pem"):
        self.store_path = store_path
        self.key_path = key_path
        self._key = self._load_or_create_key()
        self._pub = self._key.public_key()
        self._use_supabase = supabase_store.is_configured()
        self._store = self._load_store()

    def _load_or_create_key(self) -> Ed25519PrivateKey:
        if os.path.exists(self.key_path):
            with open(self.key_path, "rb") as f:
                return serialization.load_pem_private_key(f.read(), password=None)
        key = Ed25519PrivateKey.generate()
        with open(self.key_path, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        return key

    def _load_store(self) -> dict:
        if self._use_supabase:
            rows = supabase_store.select_all("credentials")
            return {row["code_id"]: self._row_to_record(row) for row in rows}
        # Local encrypted-JSON stop-gap (Fernet), used when SUPABASE_URL/KEY
        # aren't set. Transparently reads legacy plaintext files too.
        # See qrl_engine/security.py.
        return security.load_encrypted_json(self.store_path, self.store_path + ".key", {})

    def _save_store(self) -> None:
        """Full-store rewrite -- only used by the local-JSON path. The
        Supabase path never calls this; it upserts a single changed record
        via _persist_record() instead (see issue()/revoke())."""
        security.save_encrypted_json(self.store_path, self.store_path + ".key", self._store)

    def _persist_record(self, code_id: str) -> None:
        """Write the single changed record to whichever backend is active."""
        if self._use_supabase:
            supabase_store.upsert("credentials", self._record_to_row(code_id, self._store[code_id]),
                                   on_conflict="code_id")
        else:
            self._save_store()

    @staticmethod
    def _row_to_record(row: dict) -> dict:
        """Supabase row -> the same in-memory record shape the rest of the
        code (and app.py's dashboard, which reads reg._store directly)
        already expects."""
        return {
            "id": row["code_id"], "entity": row["entity"], "destination": row["destination"],
            "usage_modes": row["usage_modes"], "assurance": row["assurance"],
            "verified": row.get("verified"), "options": row.get("options") or [],
            "status": row["status"], "created": row["created"],
            "events": row["events"], "signature": row["signature"],
        }

    @staticmethod
    def _record_to_row(code_id: str, record: dict) -> dict:
        return {
            "code_id": code_id, "entity": record["entity"], "destination": record["destination"],
            "usage_modes": record["usage_modes"], "assurance": record["assurance"],
            "verified": record.get("verified"), "options": record.get("options") or [],
            "status": record["status"], "created": record["created"],
            "events": record["events"], "signature": record["signature"],
        }

    def _sign(self, record: dict) -> str:
        return self._key.sign(_canonical(record)).hex()

    def _signature_valid(self, record: dict) -> bool:
        try:
            self._pub.verify(bytes.fromhex(record["signature"]), _canonical(record))
            return True
        except Exception:
            return False

    def issue(self, entity: str, destination: str, usage_modes: Optional[list] = None,
              assurance: str = "Authentic", verified: Optional[dict] = None, options: Optional[list] = None) -> tuple[str, str, dict]:
        code_id = uuid.uuid4().hex[:12]
        record = {
            "id": code_id, "entity": entity, "destination": destination,
            "usage_modes": usage_modes or ["verify"], "assurance": assurance,
            "verified": verified or None,
            "options": options or [],
            "status": "active", "created": int(time.time()),
            "events": [{"t": int(time.time()), "e": "issued"}],
        }
        record["signature"] = self._sign(record)
        self._store[code_id] = record
        self._persist_record(code_id)
        return code_id, RESOLVER_BASE + code_id, record

    def verify(self, code_id: str) -> VerifyResult:
        record = self._store.get(code_id)
        if record is None:
            return VerifyResult(False, "unknown")
        if not self._signature_valid(record):
            return VerifyResult(False, "bad_signature")
        if record["status"] != "active":
            return VerifyResult(False, record["status"], entity=record["entity"], status=record["status"])
        return VerifyResult(True, "verified", entity=record["entity"],
                            destination=record["destination"], usage_modes=record["usage_modes"],
                            assurance=record["assurance"], status=record["status"])

    def revoke(self, code_id: str, reason: str = "revoked") -> bool:
        record = self._store.get(code_id)
        if record is None:
            return False
        record["status"] = "revoked"
        record["events"].append({"t": int(time.time()), "e": "revoked", "reason": reason})
        record["signature"] = self._sign(record)
        self._persist_record(code_id)
        return True

    def resolve_url(self, code_id: str) -> str:
        return RESOLVER_BASE + code_id
