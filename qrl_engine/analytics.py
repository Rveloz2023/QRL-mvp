"""Privacy-conscious scan logging for QRL. Append-only JSON for the MVP.
Stores only: code id, timestamp, user-agent CLASS (mobile/desktop/other), and a
salted-hash prefix of the IP (never the raw IP). Swap for Postgres in Phase 1+.
"""
from __future__ import annotations
import json, os, time, hashlib
from typing import Optional

from . import security
from . import supabase_store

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
        self._use_supabase = supabase_store.is_configured()
        self._events = self._load()

    def _load(self):
        if self._use_supabase:
            rows = supabase_store.select_all("scan_events")
            return [{"id": r["code_id"], "t": r["t"], "ua": r["ua"], "ipp": r["ipp"],
                     "result": r["result"]} for r in rows]
        # Local encrypted-JSON stop-gap (Fernet), used when SUPABASE_URL/KEY
        # aren't set. Transparently reads legacy plaintext files too.
        # See qrl_engine/security.py.
        return security.load_encrypted_json(self.path, self.path + ".key", [])

    def _save(self):
        """Full-log rewrite -- only used by the local-JSON path. The
        Supabase path never calls this; log() inserts one new row instead,
        since scan events are append-only and rewriting the whole table on
        every scan would be wasteful and racy under concurrent scans."""
        security.save_encrypted_json(self.path, self.path + ".key", self._events)

    def log(self, code_id: str, ua: str = "", ip: str = "", result: str = "verified"):
        event = {"id": code_id, "t": int(time.time()),
                  "ua": _ua_class(ua), "ipp": _coarse_ip(ip), "result": result}
        self._events.append(event)
        if self._use_supabase:
            supabase_store.insert("scan_events", {
                "code_id": event["id"], "t": event["t"],
                "ua": event["ua"], "ipp": event["ipp"], "result": event["result"],
            })
        else:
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
