"""
Minimal Supabase (PostgREST) storage backend for QRL.

Talks to Supabase's REST API directly over HTTPS via `requests` -- no
`supabase-py` client dependency, keeping the engine's dependency footprint
small and the behavior easy to reason about/test.

Activated when SUPABASE_URL and SUPABASE_KEY env vars are both set;
otherwise callers (Registry, ScanLog) fall back to the local encrypted-JSON
stop-gap (qrl_engine/security.py). This means existing tests, and any local
dev run without Supabase configured, are completely unaffected.

Security note (corrected 2026-08-21 -- an earlier version of this docstring
incorrectly said to use the anon/publishable key; that contradicted the
actual database design in supabase/schema.sql and would have failed every
request): SUPABASE_KEY here MUST be the service_role key, not anon. The
schema enables RLS with NO policies granted to anon/authenticated
(`revoke all on ... from anon, authenticated`) -- by design, only the
service_role key (which bypasses RLS entirely) can read/write these tables.
This is the correct model for this app specifically because the Flask
backend is a trusted server-side service that never runs in a browser or is
otherwise exposed directly to end users; there is no client-side code that
would need the more restricted anon key. Treat the service_role key as a
fully privileged secret -- same handling as any other production credential
(env var / secret manager, never committed, never logged).
"""
from __future__ import annotations

import os
import requests

_TIMEOUT = 10


def is_configured() -> bool:
    return bool(os.environ.get("SUPABASE_URL") and os.environ.get("SUPABASE_KEY"))


def _headers(extra: dict | None = None) -> dict:
    key = os.environ["SUPABASE_KEY"]
    h = {
        "apikey": key,
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }
    if extra:
        h.update(extra)
    return h


def _base_url() -> str:
    return os.environ["SUPABASE_URL"].rstrip("/") + "/rest/v1"


def select_all(table: str) -> list:
    r = requests.get(
        f"{_base_url()}/{table}",
        headers=_headers(),
        params={"select": "*", "order": "created" if table == "credentials" else "t"},
        timeout=_TIMEOUT,
    )
    r.raise_for_status()
    return r.json()


def upsert(table: str, row: dict, on_conflict: str) -> dict:
    """Insert-or-update a single row, matched on `on_conflict` (a column
    with a unique constraint, e.g. 'code_id')."""
    r = requests.post(
        f"{_base_url()}/{table}",
        headers=_headers({"Prefer": "resolution=merge-duplicates,return=representation"}),
        params={"on_conflict": on_conflict},
        json=row,
        timeout=_TIMEOUT,
    )
    r.raise_for_status()
    return r.json()


def insert(table: str, row: dict) -> dict:
    r = requests.post(
        f"{_base_url()}/{table}",
        headers=_headers({"Prefer": "return=representation"}),
        json=row,
        timeout=_TIMEOUT,
    )
    r.raise_for_status()
    return r.json()
