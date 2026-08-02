"""
Minimal Supabase (PostgREST) storage backend for QRL.

Talks to Supabase's REST API directly over HTTPS via `requests` -- no
`supabase-py` client dependency, keeping the engine's dependency footprint
small and the behavior easy to reason about/test.

Activated when SUPABASE_URL and SUPABASE_KEY env vars are both set;
otherwise callers (Registry, ScanLog) fall back to the local encrypted-JSON
stop-gap (qrl_engine/security.py). This means existing tests, and any local
dev run without Supabase configured, are completely unaffected.

Security note: SUPABASE_KEY here is expected to be the anon/publishable key
(the service_role key is deliberately never exposed by the Supabase MCP
management tools, and shouldn't be pasted into a repo/env by hand either
without a real secrets story). Because this app is a trusted backend, not a
browser client, the RLS policies on `credentials` and `scan_events`
(see migration 001_qrl_registry_and_scans.sql) grant the anon role the
specific select/insert/update this service needs -- no delete, and nothing
broader. This is an appropriate tradeoff for a pre-launch MVP with no public
traffic yet; before real user data flows through this, swap to a
service_role key held in a proper secret store and drop the anon RLS grants.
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
