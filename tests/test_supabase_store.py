"""
Tests for the Supabase storage backend (qrl_engine/supabase_store.py) and its
wiring into Registry / ScanLog.

Important, honest caveat: this sandbox's outbound network is allowlisted and
does NOT permit reaching the real Supabase project's REST API
(confirmed: the proxy returns `403 blocked-by-allowlist` for
*.supabase.co). So these tests cannot do a live round-trip against the real
project. What they DO prove, for real: the request/response handling in
supabase_store.py, and the Registry/ScanLog wiring on top of it, work
correctly against a server that speaks the same PostgREST protocol shape
Supabase uses (same endpoints, same `Prefer` header semantics, same
JSON-array response format). That is everything that's within this
sandbox's power to verify; the actual network reachability of the real
project has to be confirmed from a real deployment (already a pending
checklist item -- "Deploy public HTTPS URL").

Run: PYTHONPATH=. python -m pytest tests/test_supabase_store.py -v
"""
from __future__ import annotations

import threading
import time

import pytest
from flask import Flask, jsonify, request
from werkzeug.serving import make_server

from qrl_engine import supabase_store
from qrl_engine.registry import Registry
from qrl_engine.analytics import ScanLog


class _MockPostgREST:
    """A minimal PostgREST-shaped mock: enough of /rest/v1/<table> GET/POST
    semantics (including `Prefer: resolution=merge-duplicates` upsert
    behavior) to exercise supabase_store.py exactly as the real Supabase
    REST API would."""

    def __init__(self):
        self.tables = {"credentials": {}, "scan_events": []}
        self._next_event_id = 1
        self.app = Flask(__name__)
        self.received_headers = []

        @self.app.route("/rest/v1/<table>", methods=["GET"])
        def get_table(table):
            self.received_headers.append(dict(request.headers))
            if table == "credentials":
                return jsonify(list(self.tables["credentials"].values()))
            return jsonify(self.tables["scan_events"])

        @self.app.route("/rest/v1/<table>", methods=["POST"])
        def post_table(table):
            self.received_headers.append(dict(request.headers))
            body = request.get_json(force=True)
            prefer = request.headers.get("Prefer", "")
            if table == "credentials":
                # upsert semantics keyed on code_id, mirroring
                # `on_conflict=code_id` + `resolution=merge-duplicates`
                assert "merge-duplicates" in prefer, "expected upsert Prefer header on credentials POST"
                self.tables["credentials"][body["code_id"]] = body
                return jsonify([body]), 201
            else:
                row = dict(body)
                row["event_id"] = self._next_event_id
                self._next_event_id += 1
                self.tables["scan_events"].append(row)
                return jsonify([row]), 201

        self._server = None
        self._thread = None
        self.port = None

    def start(self):
        self._server = make_server("127.0.0.1", 0, self.app)
        self.port = self._server.server_port
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        time.sleep(0.2)

    def stop(self):
        self._server.shutdown()
        self._thread.join(timeout=5)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"


@pytest.fixture
def mock_supabase(monkeypatch):
    srv = _MockPostgREST()
    srv.start()
    monkeypatch.setenv("SUPABASE_URL", srv.url)
    monkeypatch.setenv("SUPABASE_KEY", "test-anon-key-not-real")
    yield srv
    srv.stop()


# ---------------------------------------------------------------------------
# 1. supabase_store.py request/response handling, in isolation
# ---------------------------------------------------------------------------

def test_is_configured_reflects_env_vars(monkeypatch):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    assert supabase_store.is_configured() is False
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_KEY", "x")
    assert supabase_store.is_configured() is True


def test_select_all_returns_empty_list_on_fresh_table(mock_supabase):
    assert supabase_store.select_all("credentials") == []
    assert supabase_store.select_all("scan_events") == []


def test_upsert_sends_correct_headers_and_lands_in_mock_store(mock_supabase):
    row = {
        "code_id": "abc123", "entity": "TestCo", "destination": "https://example.com",
        "usage_modes": ["verify"], "assurance": "Authentic", "status": "active",
        "verified": None, "options": [], "created": 111, "events": [], "signature": "sig1",
    }
    result = supabase_store.upsert("credentials", row, on_conflict="code_id")
    assert result[0]["code_id"] == "abc123"
    assert mock_supabase.tables["credentials"]["abc123"]["entity"] == "TestCo"
    # confirm the apikey/Authorization headers were actually sent, matching
    # what a real Supabase REST call requires
    last_headers = mock_supabase.received_headers[-1]
    assert last_headers.get("Apikey") == "test-anon-key-not-real"
    assert last_headers.get("Authorization") == "Bearer test-anon-key-not-real"


def test_insert_lands_a_new_row(mock_supabase):
    row = {"code_id": "abc123", "t": 111, "ua": "mobile", "ipp": "deadbeef", "result": "verified"}
    result = supabase_store.insert("scan_events", row)
    assert result[0]["code_id"] == "abc123"
    assert len(mock_supabase.tables["scan_events"]) == 1


# ---------------------------------------------------------------------------
# 2. Registry / ScanLog wired to the Supabase backend end-to-end
# ---------------------------------------------------------------------------

def test_registry_issue_verify_revoke_cycle_against_mock_supabase(mock_supabase, tmp_path):
    reg = Registry(store_path=str(tmp_path / "unused_registry.json"),
                    key_path=str(tmp_path / "unused_issuer_key.pem"))
    assert reg._use_supabase is True

    code_id, url, record = reg.issue("Acme Live Events", "https://example.com/ticket",
                                      ["authenticate", "authorize"], "Trusted")
    assert code_id in mock_supabase.tables["credentials"], \
        "issue() must have written through to the mock Supabase backend"

    v = reg.verify(code_id)
    assert v.ok is True and v.reason == "verified"

    assert reg.revoke(code_id, "test revoke") is True
    assert mock_supabase.tables["credentials"][code_id]["status"] == "revoked"

    v2 = reg.verify(code_id)
    assert v2.ok is False and v2.reason == "revoked"

    # a brand-new Registry instance (simulating a fresh process/pod) must be
    # able to load this record back FROM Supabase, not from any local file
    reg2 = Registry(store_path=str(tmp_path / "unused_registry.json"),
                     key_path=str(tmp_path / "unused_issuer_key.pem"))
    assert reg2._use_supabase is True
    v3 = reg2.verify(code_id)
    assert v3.ok is False and v3.reason == "revoked", \
        "a fresh Registry instance must read the persisted state back from Supabase"


def test_scanlog_against_mock_supabase(mock_supabase, tmp_path):
    log = ScanLog(path=str(tmp_path / "unused_scans.json"))
    assert log._use_supabase is True

    log.log("code1", ua="iPhone Mobile Safari", ip="1.2.3.4", result="verified")
    log.log("code1", ua="Mozilla desktop", ip="1.2.3.4", result="verified")
    log.log("code2", ua="curl/8.0", ip="5.6.7.8", result="revoked")

    assert len(mock_supabase.tables["scan_events"]) == 3

    stats = log.stats()
    assert stats["total_scans"] == 3
    assert stats["by_code"]["code1"]["scans"] == 2
    assert stats["by_code"]["code1"]["mobile"] == 1

    # a fresh ScanLog instance must read events back from Supabase
    log2 = ScanLog(path=str(tmp_path / "unused_scans.json"))
    assert log2.stats()["total_scans"] == 3
