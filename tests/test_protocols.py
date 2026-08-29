"""
Tests for the three distinct protocols behind the authenticate / authorize /
verify usage verbs (qrl_engine/registry.py).

Section 1 exercises Registry directly (fast, precise -- proves the protocol
logic itself: scope gating, mode declaration gating, challenge validity/
expiry/single-use). Section 2 goes through the real Flask app via its test
client (same philosophy as test_security.py: no mocking, so a pass here
means the HTTP wiring -- routes, JSON in/out, rate limiting -- actually
works end-to-end, not just that Registry's methods look right in isolation).

Run: PYTHONPATH=. python -m pytest tests/test_protocols.py -v
"""
from __future__ import annotations

import io
import re
import time

import pytest

from qrl_engine.registry import Registry


# ---------------------------------------------------------------------------
# 1. Registry-level: the protocol logic itself
# ---------------------------------------------------------------------------

@pytest.fixture
def reg(tmp_path):
    return Registry(store_path=str(tmp_path / "registry.json"), key_path=str(tmp_path / "issuer_key.pem"))


def test_verify_unaffected_by_new_fields(reg):
    """verify() must still work exactly as before for a plain credential
    with no authorize/authenticate modes and no authorized_actions --
    confirms this feature didn't change verify()'s existing contract."""
    code_id, _, _ = reg.issue("Acme", "https://example.com", usage_modes=["verify"])
    v = reg.verify(code_id)
    assert v.ok is True and v.reason == "verified"


# --- authorize -------------------------------------------------------------

def test_authorize_allows_a_scoped_action(reg):
    code_id, _, _ = reg.issue("DoorCo", "https://example.com/door3",
                               usage_modes=["authorize"], authorized_actions=["entry", "exit"])
    r = reg.authorize(code_id, "entry")
    assert r.ok is True and r.reason == "authorized"


def test_authorize_denies_an_unscoped_action(reg):
    """A valid, active, genuine credential is still denied if the specific
    action isn't in its scope -- this is the whole point of authorize
    being distinct from verify."""
    code_id, _, _ = reg.issue("DoorCo", "https://example.com/door3",
                               usage_modes=["authorize"], authorized_actions=["entry"])
    r = reg.authorize(code_id, "payment")
    assert r.ok is False and r.reason == "action_not_authorized"


def test_authorize_denies_when_mode_not_declared(reg):
    """Defense in depth: even if authorized_actions happens to contain the
    action, authorize() must refuse to run for a credential that never
    declared "authorize" as a usage mode."""
    code_id, _, _ = reg.issue("DoorCo", "https://example.com/door3",
                               usage_modes=["verify"], authorized_actions=["entry"])
    r = reg.authorize(code_id, "entry")
    assert r.ok is False and r.reason == "mode_not_declared"


def test_authorize_unknown_code(reg):
    r = reg.authorize("does-not-exist", "entry")
    assert r.ok is False and r.reason == "unknown"


def test_authorize_denies_revoked_credential_even_if_scoped(reg):
    code_id, _, _ = reg.issue("DoorCo", "https://example.com/door3",
                               usage_modes=["authorize"], authorized_actions=["entry"])
    reg.revoke(code_id, "compromised")
    r = reg.authorize(code_id, "entry")
    assert r.ok is False and r.reason == "revoked"


# --- authenticate ------------------------------------------------------------

def test_authenticate_start_none_when_mode_not_declared(reg):
    code_id, _, _ = reg.issue("Acme", "https://example.com", usage_modes=["verify"])
    assert reg.authenticate_start(code_id) is None


def test_authenticate_start_none_for_unknown_code(reg):
    assert reg.authenticate_start("does-not-exist") is None


def test_authenticate_full_round_trip_succeeds_once(reg):
    code_id, _, _ = reg.issue("Acme", "https://example.com", usage_modes=["authenticate"])
    challenge = reg.authenticate_start(code_id)
    assert challenge is not None
    assert challenge["code_id"] == code_id
    assert challenge["expires_in"] > 0

    r = reg.authenticate_check(code_id, challenge["challenge_id"])
    assert r.ok is True and r.reason == "authenticated"


def test_authenticate_replay_is_rejected(reg):
    """The exact same challenge redeemed twice must fail the second time --
    this is the anti-replay guarantee that makes authenticate structurally
    different from a stateless read."""
    code_id, _, _ = reg.issue("Acme", "https://example.com", usage_modes=["authenticate"])
    challenge = reg.authenticate_start(code_id)

    first = reg.authenticate_check(code_id, challenge["challenge_id"])
    assert first.ok is True

    second = reg.authenticate_check(code_id, challenge["challenge_id"])
    assert second.ok is False and second.reason == "replayed_challenge"


def test_authenticate_rejects_token_bound_to_a_different_code(reg):
    """A signed, unexpired, never-used token is still rejected if presented
    against a different code_id than the one it was issued for -- proves
    the code_id binding is actually enforced, not just cosmetic."""
    code_a, _, _ = reg.issue("Acme", "https://a.example", usage_modes=["authenticate"])
    code_b, _, _ = reg.issue("Beta", "https://b.example", usage_modes=["authenticate"])
    challenge_a = reg.authenticate_start(code_a)

    r = reg.authenticate_check(code_b, challenge_a["challenge_id"])
    assert r.ok is False and r.reason == "invalid_challenge"


def test_authenticate_rejects_tampered_token(reg):
    code_id, _, _ = reg.issue("Acme", "https://example.com", usage_modes=["authenticate"])
    challenge = reg.authenticate_start(code_id)
    tampered = challenge["challenge_id"][:-2] + ("aa" if challenge["challenge_id"][-2:] != "aa" else "bb")

    r = reg.authenticate_check(code_id, tampered)
    assert r.ok is False and r.reason == "invalid_challenge"


def test_authenticate_rejects_garbage_token(reg):
    code_id, _, _ = reg.issue("Acme", "https://example.com", usage_modes=["authenticate"])
    r = reg.authenticate_check(code_id, "not-a-real-token-at-all")
    assert r.ok is False and r.reason == "invalid_challenge"


def test_authenticate_rejects_expired_token(reg):
    """Build an already-expired token directly (rather than sleeping past
    the real TTL) -- exercises the exact same expiry check with no test
    slowdown."""
    code_id, _, _ = reg.issue("Acme", "https://example.com", usage_modes=["authenticate"])
    expired_token = reg._challenge_token(code_id, "somenonce", int(time.time()) - 5)

    r = reg.authenticate_check(code_id, expired_token)
    assert r.ok is False and r.reason == "expired_challenge"


def test_authenticate_denies_when_mode_not_declared_even_with_valid_challenge(reg):
    """authenticate_start() already refuses to issue a challenge for a
    credential that hasn't declared the mode, so this simulates the case
    where a caller somehow has a validly-signed token anyway (e.g. issued
    before a hypothetical mode change) -- authenticate_check must still
    refuse, not just authenticate_start."""
    code_id, _, _ = reg.issue("Acme", "https://example.com", usage_modes=["verify"])
    forged_but_correctly_signed = reg._challenge_token(code_id, "n", int(time.time()) + 90)

    r = reg.authenticate_check(code_id, forged_but_correctly_signed)
    assert r.ok is False and r.reason == "mode_not_declared"


def test_authenticate_consumes_token_even_when_credential_is_revoked(reg):
    """Ordering check: the single-use claim happens before the base
    credential check, so a token gets burned on first use regardless of
    whether the credential turns out to be revoked -- a second attempt
    must report replayed_challenge, not re-evaluate revoked status."""
    code_id, _, _ = reg.issue("Acme", "https://example.com", usage_modes=["authenticate"])
    challenge = reg.authenticate_start(code_id)
    reg.revoke(code_id, "compromised")

    first = reg.authenticate_check(code_id, challenge["challenge_id"])
    assert first.ok is False and first.reason == "revoked"

    second = reg.authenticate_check(code_id, challenge["challenge_id"])
    assert second.ok is False and second.reason == "replayed_challenge"


# ---------------------------------------------------------------------------
# 2. Real Flask app, real HTTP, real routes
# ---------------------------------------------------------------------------

import app as appmod  # noqa: E402


@pytest.fixture
def client():
    appmod.app.config["TESTING"] = True
    with appmod.app.test_client() as c:
        yield c


def _csrf_token(client):
    # The intake/issuer tool moved from "/" (now the marketing homepage) to
    # "/app" when the marketing site was added; the CSRF meta tag lives there.
    r = client.get("/app")
    html = r.get_data(as_text=True)
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    return m.group(1)


def _get_kyc_proof(client, token, contact):
    r = client.post("/register/start", json={"contact": contact}, headers={"X-CSRFToken": token})
    data = r.get_json()
    r = client.post("/register/verify",
                     json={"challenge_id": data["challenge_id"], "code": data["demo_code"]},
                     headers={"X-CSRFToken": token})
    return r.get_json()["kyc_proof"]


def _issue(client, entity, usage_modes, authorized_actions=None, contact_suffix=""):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, f"protocols-test{contact_suffix}@example.com")
    r = client.post("/issue", json={
        "kyc_proof": proof, "entity": entity, "destination": "https://example.com",
        "usage_modes": usage_modes, "authorized_actions": authorized_actions or [],
    })
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()["id"]


def test_e2e_authorize_endpoint(client):
    code_id = _issue(client, "DoorCo", ["authorize"], ["entry"], "-1")

    ok = client.post(f"/api/authorize/{code_id}", json={"action": "entry"})
    assert ok.status_code == 200
    assert ok.get_json()["ok"] is True and ok.get_json()["reason"] == "authorized"

    denied = client.post(f"/api/authorize/{code_id}", json={"action": "payment"})
    assert denied.status_code == 200
    assert denied.get_json()["ok"] is False and denied.get_json()["reason"] == "action_not_authorized"


def test_e2e_authorize_missing_action_is_400(client):
    code_id = _issue(client, "DoorCo", ["authorize"], ["entry"], "-2")
    r = client.post(f"/api/authorize/{code_id}", json={})
    assert r.status_code == 400


def test_e2e_authenticate_full_round_trip(client):
    code_id = _issue(client, "Acme", ["authenticate"], contact_suffix="-3")

    start = client.post(f"/api/authenticate/start/{code_id}")
    assert start.status_code == 200
    challenge_id = start.get_json()["challenge_id"]

    check = client.post(f"/api/authenticate/check/{code_id}", json={"challenge_id": challenge_id})
    assert check.status_code == 200
    assert check.get_json()["ok"] is True and check.get_json()["reason"] == "authenticated"

    replay = client.post(f"/api/authenticate/check/{code_id}", json={"challenge_id": challenge_id})
    assert replay.status_code == 200
    assert replay.get_json()["ok"] is False and replay.get_json()["reason"] == "replayed_challenge"


def test_e2e_authenticate_start_404_for_unknown_code(client):
    r = client.post("/api/authenticate/start/does-not-exist")
    assert r.status_code == 404


def test_e2e_authenticate_check_missing_challenge_id_is_400(client):
    code_id = _issue(client, "Acme", ["authenticate"], contact_suffix="-4")
    r = client.post(f"/api/authenticate/check/{code_id}", json={})
    assert r.status_code == 400
