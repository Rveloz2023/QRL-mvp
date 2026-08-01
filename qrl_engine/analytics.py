"""Privacy-conscious scan logging for QRL. Append-only JSON for the MVP.
Stores only: code id, timestamp, user-agent CLASS (mobile/desktop/other), and a
salted-hash prefix of the IP (never the raw IP). Swap for Postgres in Phase 1+.
"""
from __future__ import annotations
import json, os, time, hashlib
from typing import Optional

from . import security

_SALT = "qrl-mvp-demo-salt"  # rotate/secret in production


def _ua_class(ua: str) -> str:
    u = (ua or "").lower()
    if any(k in u for k in ("iphone", "android", "mobile")):
        return "mobile"
    if any(k in u for k in ("mozilla", "chrome", "safari", "curl", "wget")):
        return "desktop"
    return "other"


def _coarse_ip(ip: str) -> str:
    return hashlib.sha256((_SALT + (ip or "")).encode()).hexdigest()[:8]


class ScanLog:
    def __init__(self, path: str = "scans.json"):
        self.path = path
        self._events = self._load()

    def _load(self):
        # Stop-gap at-rest encryption (Fernet) until the Supabase migration;
        # transparently reads legacy plaintext files too. See qrl_engine/security.py.
        return security.load_encrypted_json(self.path, self.path + ".key", [])

    def _save(self):
        security.save_encrypted_json(self.path, self.path + ".key", self._events)

    def log(self, code_id: str, ua: str = "", ip: str = "", result: str = "verified"):
        self._events.append({
            "id": code_id, "t": int(time.time()),
            "ua": _ua_class(ua), "ipp": _coarse_ip(ip), "result": result,
        })
        self._save()

    def for_code(self, code_id: str):
        return [e for e in self._events if e["id"] == code_id]

    def stats(self):
        by_code = {}
        for e in self._events:
            s = by_code.setdefault(e["id"], {"scans": 0, "last": 0, "mobile": 0})
            s["scans"] += 1
            s["last"] = max(s["last"], e["t"])
            if e["ua"] == "mobile":
                s["mobile"] += 1
        return {"total_scans": len(self._events), "by_code": by_code}
