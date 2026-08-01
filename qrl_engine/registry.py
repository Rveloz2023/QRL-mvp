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
        # Stop-gap at-rest encryption (Fernet) until the Supabase migration;
        # transparently reads legacy plaintext files too. See qrl_engine/security.py.
        return security.load_encrypted_json(self.store_path, self.store_path + ".key", {})

    def _save_store(self) -> None:
        security.save_encrypted_json(self.store_path, self.store_path + ".key", self._store)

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
        self._save_store()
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
        self._save_store()
        return True

    def resolve_url(self, code_id: str) -> str:
        return RESOLVER_BASE + code_id
