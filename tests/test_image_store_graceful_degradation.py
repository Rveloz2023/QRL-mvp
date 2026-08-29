"""
Tests for ImageStore's graceful handling of a missing 'images' table in
Supabase (a 404 from PostgREST) -- proving the real production incident
from 2026-08-29 (every gunicorn worker crash-looped, taking the whole
site down with "Service Unavailable", because ImageStore's constructor
runs at app.py's module level before any request is served) cannot
recur.

These tests mock supabase_store.select_all/upsert directly rather than
standing up a real mock HTTP server, since the thing under test is
ImageStore's error-handling logic, not supabase_store's HTTP behavior
(already covered by tests/test_supabase_store.py).
"""
import requests
import pytest

from qrl_engine.image_store import ImageStore
from qrl_engine import supabase_store


def _http_error_404():
    resp = requests.Response()
    resp.status_code = 404
    return requests.exceptions.HTTPError(response=resp)


def _http_error_401():
    resp = requests.Response()
    resp.status_code = 401
    return requests.exceptions.HTTPError(response=resp)


@pytest.fixture
def supabase_configured(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://fake-project.supabase.co")
    monkeypatch.setenv("SUPABASE_KEY", "fake-service-role-key")


def test_constructor_does_not_crash_when_table_missing(supabase_configured, monkeypatch):
    """The core regression test: constructing an ImageStore when the
    'images' table returns a 404 must NOT raise -- this is exactly what
    crashed every worker process in the real incident."""
    monkeypatch.setattr(supabase_store, "select_all", lambda table: (_ for _ in ()).throw(_http_error_404()))
    store = ImageStore()  # must not raise
    assert store.get("qr:anything") is None  # starts empty, as documented


def test_get_returns_none_gracefully_after_missing_table(supabase_configured, monkeypatch):
    monkeypatch.setattr(supabase_store, "select_all", lambda table: (_ for _ in ()).throw(_http_error_404()))
    store = ImageStore()
    assert store.get("qr:some-code") is None
    assert store.exists("qr:some-code") is False


def test_save_does_not_crash_when_table_missing(supabase_configured, monkeypatch):
    """The write-path regression test: issuing a credential (which calls
    save()) must not 500 just because the table doesn't exist yet."""
    monkeypatch.setattr(supabase_store, "select_all", lambda table: (_ for _ in ()).throw(_http_error_404()))

    def failing_upsert(table, row, on_conflict):
        raise _http_error_404()
    monkeypatch.setattr(supabase_store, "upsert", failing_upsert)

    store = ImageStore()
    store.save("qr:new-code", b"fake-png-bytes")  # must not raise


def test_save_keeps_image_in_memory_even_if_supabase_persist_fails(supabase_configured, monkeypatch):
    """Degraded, not broken: even though Supabase can't persist it, the
    SAME ImageStore instance should still be able to retrieve what it just
    saved for the rest of its own process lifetime (in-memory self._store
    still gets updated -- only the Supabase round-trip is skipped)."""
    monkeypatch.setattr(supabase_store, "select_all", lambda table: (_ for _ in ()).throw(_http_error_404()))

    def failing_upsert(table, row, on_conflict):
        raise _http_error_404()
    monkeypatch.setattr(supabase_store, "upsert", failing_upsert)

    store = ImageStore()
    store.save("qr:new-code", b"fake-png-bytes")
    assert store.get("qr:new-code") == b"fake-png-bytes"


def test_non_404_errors_still_raise_on_read(supabase_configured, monkeypatch):
    """Only a 404 (missing table) should be swallowed. A 401 (wrong/
    revoked API key) or any other real error must still surface loudly --
    silently swallowing THAT would hide a genuine misconfiguration."""
    monkeypatch.setattr(supabase_store, "select_all", lambda table: (_ for _ in ()).throw(_http_error_401()))
    with pytest.raises(requests.exceptions.HTTPError):
        ImageStore()


def test_non_404_errors_still_raise_on_write(supabase_configured, monkeypatch):
    monkeypatch.setattr(supabase_store, "select_all", lambda table: [])

    def failing_upsert(table, row, on_conflict):
        raise _http_error_401()
    monkeypatch.setattr(supabase_store, "upsert", failing_upsert)

    store = ImageStore()
    with pytest.raises(requests.exceptions.HTTPError):
        store.save("qr:some-code", b"fake-png-bytes")


def test_normal_operation_unaffected_when_table_exists(supabase_configured, monkeypatch):
    """Confirms this fix doesn't change normal, healthy behavior at all --
    when the table genuinely exists and works, everything round-trips
    exactly as before."""
    fake_db = {}

    def working_select_all(table):
        return [{"image_key": k, "data_base64": v} for k, v in fake_db.items()]

    def working_upsert(table, row, on_conflict):
        fake_db[row["image_key"]] = row["data_base64"]
        return row

    monkeypatch.setattr(supabase_store, "select_all", working_select_all)
    monkeypatch.setattr(supabase_store, "upsert", working_upsert)

    store = ImageStore()
    store.save("qr:healthy-case", b"real-png-bytes")
    assert store.get("qr:healthy-case") == b"real-png-bytes"
