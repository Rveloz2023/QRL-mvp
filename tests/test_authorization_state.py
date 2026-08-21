"""
Tests for qrl_engine/authorization_state.py and the registry's new
suspend()/reinstate() methods that back the SUSPENDED state.

Proves, by actually running:
  1. Every VerifyResult reason/status this registry can genuinely produce
     maps to the expected state code -- not by inspecting the mapping
     table, but by driving the real registry into each state and
     classifying the real VerifyResult it returns.
  2. Unrecognized/unexpected reasons fail closed to SECURITY_EVENT, not to
     something permissive.
  3. suspend()/reinstate() have the correct one-way constraints: only
     active -> suspended, only suspended -> active, revoked is never
     reversible via reinstate().
  4. The signed state response is genuinely signed (tamper is detected)
     and independently verifiable via verify_state_signature().
  5. build_identified_state() (the two-stage handshake) only fires for
     credentials that declare "authenticate", and returns None otherwise.
"""
import pytest

from qrl_engine.registry import Registry
from qrl_engine import authorization_state as astate


@pytest.fixture
def reg(tmp_path, monkeypatch):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.setenv("QRL_AUTHN_SECRET", "test-secret")
    store = str(tmp_path / "registry.json")
    key = str(tmp_path / "issuer_key.pem")
    return Registry(store_path=store, key_path=key)


def test_active_verify_classifies_authorized(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"])
    v = reg.verify(cid)
    c = astate.classify(v)
    assert c.state == astate.AUTHORIZED
    assert c.color_name == "green"


def test_revoked_classifies_revoked(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"])
    reg.revoke(cid)
    v = reg.verify(cid)
    c = astate.classify(v)
    assert c.state == astate.REVOKED
    assert c.color_name == "red"


def test_suspended_classifies_suspended(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"])
    assert reg.suspend(cid) is True
    v = reg.verify(cid)
    c = astate.classify(v)
    assert c.state == astate.SUSPENDED
    assert c.color_name == "purple"


def test_unknown_code_classifies_security_event(reg):
    v = reg.verify("does-not-exist")
    c = astate.classify(v)
    assert c.state == astate.SECURITY_EVENT
    assert c.color_name == "black"


def test_tampered_record_classifies_security_event(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"])
    reg._store[cid]["entity"] = "Tampered Name"  # break the signature deliberately
    v = reg.verify(cid)
    assert v.reason == "bad_signature"
    c = astate.classify(v)
    assert c.state == astate.SECURITY_EVENT


def test_authorize_scope_denial_classifies_additional_verification_required(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["authorize"],
                          authorized_actions=["entry"])
    v = reg.authorize(cid, "payment")  # valid credential, wrong scope
    c = astate.classify(v)
    assert c.state == astate.ADDITIONAL_VERIFICATION_REQUIRED
    assert c.color_name == "orange"


def test_replayed_challenge_classifies_security_event(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["authenticate"])
    start = reg.authenticate_start(cid)
    challenge_id = start["challenge_id"]
    r1 = reg.authenticate_check(cid, challenge_id)
    assert r1.ok
    r2 = reg.authenticate_check(cid, challenge_id)  # replay the same token
    assert r2.reason == "replayed_challenge"
    c = astate.classify(r2)
    assert c.state == astate.SECURITY_EVENT


def test_unrecognized_reason_fails_closed(reg):
    """A VerifyResult with a reason this codebase has never actually
    produced must still fail closed to SECURITY_EVENT, not default to
    something permissive."""
    from qrl_engine.registry import VerifyResult
    bogus = VerifyResult(ok=True, reason="some_new_reason_nobody_mapped_yet")
    c = astate.classify(bogus)
    assert c.state == astate.SECURITY_EVENT


# ---------------- suspend / reinstate constraints ----------------

def test_suspend_only_works_from_active(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example")
    assert reg.suspend(cid) is True
    assert reg._store[cid]["status"] == "suspended"


def test_suspend_refuses_on_already_revoked(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example")
    reg.revoke(cid)
    assert reg.suspend(cid) is False
    assert reg._store[cid]["status"] == "revoked"


def test_suspend_refuses_on_already_suspended(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example")
    reg.suspend(cid)
    assert reg.suspend(cid) is False  # idempotent refusal, not a double-event


def test_reinstate_only_works_from_suspended(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example")
    reg.suspend(cid)
    assert reg.reinstate(cid) is True
    assert reg._store[cid]["status"] == "active"


def test_reinstate_refuses_on_revoked_no_undo_path(reg):
    """Revocation is final in this MVP -- reinstate() must never bring a
    revoked credential back, even though the method name might otherwise
    suggest a generic 'undo'."""
    cid, _, _ = reg.issue("Acme", "https://acme.example")
    reg.revoke(cid)
    assert reg.reinstate(cid) is False
    assert reg._store[cid]["status"] == "revoked"


def test_reinstate_refuses_on_already_active(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example")
    assert reg.reinstate(cid) is False  # never suspended, nothing to reinstate


def test_suspend_and_reinstate_are_signed_and_audited(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example")
    reg.suspend(cid, reason="fraud review")
    reg.reinstate(cid, reason="cleared")
    events = reg._store[cid]["events"]
    kinds = [e["e"] for e in events]
    assert kinds == ["issued", "suspended", "reinstated"]
    assert events[1]["reason"] == "fraud review"
    assert events[2]["reason"] == "cleared"
    # Record signature must still verify after both status changes.
    assert reg.verify(cid).ok


# ---------------- signed state response ----------------

def test_build_signed_state_round_trips_and_verifies(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"])
    payload = astate.build_signed_state(reg, cid)
    assert payload["state"] == astate.AUTHORIZED
    assert payload["credential_id"] == cid
    assert astate.verify_state_signature(reg, payload) is True


def test_tampered_state_response_fails_verification(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"])
    payload = astate.build_signed_state(reg, cid)
    payload["state"] = astate.REVOKED  # attacker flips the field post-signing
    assert astate.verify_state_signature(reg, payload) is False


def test_state_response_for_revoked_credential_is_red_and_signed(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"])
    reg.revoke(cid)
    payload = astate.build_signed_state(reg, cid)
    assert payload["state"] == astate.REVOKED
    assert payload["color"] == "red"
    assert astate.verify_state_signature(reg, payload) is True


# ---------------- two-stage handshake (build_identified_state) ----------------

def test_identified_state_fires_for_authenticate_credential(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["authenticate"])
    payload = astate.build_identified_state(reg, cid)
    assert payload is not None
    assert payload["state"] == astate.VERIFIED
    assert payload["color"] == "blue"
    assert astate.verify_state_signature(reg, payload) is True


def test_identified_state_none_when_authenticate_not_declared(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"])
    assert astate.build_identified_state(reg, cid) is None


def test_identified_state_none_for_revoked_credential(reg):
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["authenticate"])
    reg.revoke(cid)
    assert astate.build_identified_state(reg, cid) is None


def test_identified_state_none_for_unknown_code(reg):
    assert astate.build_identified_state(reg, "does-not-exist") is None
