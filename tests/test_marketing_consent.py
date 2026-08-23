"""
Tests for the marketing_consent field on Registry.issue().

Covers: explicit opt-in stores flag + timestamp, default (no opt-in) stores
False with no timestamp, and -- critically -- that this field NEVER affects
credential validity/verification, mirroring the same separation already
established for the payment/subscription model (a business decision this
session: "payment status and credential validity are kept fully separate").
"""
import time
import pytest

from qrl_engine.registry import Registry


@pytest.fixture
def reg(tmp_path, monkeypatch):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.setenv("QRL_AUTHN_SECRET", "test-secret")
    return Registry(store_path=str(tmp_path / "registry.json"),
                     key_path=str(tmp_path / "issuer_key.pem"))


def test_marketing_consent_true_stores_flag_and_timestamp(reg):
    before = int(time.time())
    _, _, record = reg.issue("Acme", "https://acme.example", marketing_consent=True)
    after = int(time.time())
    assert record["marketing_consent"] is True
    assert record["marketing_consent_at"] is not None
    assert before <= record["marketing_consent_at"] <= after


def test_marketing_consent_default_false_no_timestamp(reg):
    """Confirms the unchecked-by-default requirement: omitting the
    parameter entirely must NOT silently opt someone in."""
    _, _, record = reg.issue("Acme", "https://acme.example")
    assert record["marketing_consent"] is False
    assert record["marketing_consent_at"] is None


def test_marketing_consent_explicit_false_stores_false_no_timestamp(reg):
    _, _, record = reg.issue("Acme", "https://acme.example", marketing_consent=False)
    assert record["marketing_consent"] is False
    assert record["marketing_consent_at"] is None


def test_marketing_consent_does_not_affect_verification(reg):
    """The core separation requirement: a credential with marketing_consent
    False must verify exactly the same as one with it True -- this field
    must never gate or influence validity in any way."""
    cid_no, _, _ = reg.issue("Acme", "https://acme.example", marketing_consent=False)
    cid_yes, _, _ = reg.issue("Beta", "https://beta.example", marketing_consent=True)
    v_no = reg.verify(cid_no)
    v_yes = reg.verify(cid_yes)
    assert v_no.ok and v_yes.ok
    assert v_no.reason == v_yes.reason == "verified"


def test_marketing_consent_does_not_affect_dynamic_authorization_state(reg):
    """Same separation, checked at the Layer 1 dynamic state classifier
    level too -- both must classify identically as AUTHORIZED/green."""
    from qrl_engine import authorization_state as astate
    cid_no, _, _ = reg.issue("Acme", "https://acme.example", marketing_consent=False)
    cid_yes, _, _ = reg.issue("Beta", "https://beta.example", marketing_consent=True)
    state_no = astate.build_signed_state(reg, cid_no)
    state_yes = astate.build_signed_state(reg, cid_yes)
    assert state_no["state"] == state_yes["state"] == astate.AUTHORIZED


def test_record_signature_still_valid_with_marketing_consent_field(reg):
    """Confirms the new field doesn't break the existing Ed25519 signing/
    verification of the record itself."""
    cid, _, record = reg.issue("Acme", "https://acme.example", marketing_consent=True)
    assert reg.verify(cid).ok
    assert record["signature"] == reg._store[cid]["signature"]
