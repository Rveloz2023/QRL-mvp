"""
Tests for qrl_engine/accounts.py and the cascading suspend_all_for_account/
reinstate_all_for_account methods in registry.py.

Covers the core business rules decided 2026-08-27 (see
QRL_Migration_Runbook.md Section 12):
  1. Free-tier "verify" credentials are NEVER touched by account/billing
     logic, regardless of what happens to any account.
  2. Only "authorize"-mode (access-control) credentials owned by an account
     get suspended when that account's subscription lapses.
  3. Reactivation automatically reinstates them (not manual).
  4. A REVOKED credential is never reinstated by reactivation -- revocation
     remains final regardless of billing status.
"""
import pytest

from qrl_engine.accounts import AccountRegistry, STATUS_NONE, STATUS_ACTIVE, STATUS_LAPSED
from qrl_engine.registry import Registry


@pytest.fixture
def accounts(tmp_path, monkeypatch):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    return AccountRegistry(store_path=str(tmp_path / "accounts.json"),
                            key_path=str(tmp_path / "accounts.json.key"))


@pytest.fixture
def reg(tmp_path, monkeypatch):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.setenv("QRL_AUTHN_SECRET", "test-secret")
    return Registry(store_path=str(tmp_path / "registry.json"),
                     key_path=str(tmp_path / "issuer_key.pem"))


# ---------------- AccountRegistry basics ----------------

def test_create_and_get_account(accounts):
    account_id = accounts.create_account("owner@example.com")
    account = accounts.get_account(account_id)
    assert account is not None
    assert account["contact"] == "owner@example.com"
    assert account["subscription_status"] == STATUS_NONE


def test_find_account_by_contact(accounts):
    account_id = accounts.create_account("owner@example.com")
    found = accounts.find_account_by_contact("owner@example.com")
    assert found == account_id


def test_find_account_by_contact_no_match_returns_none(accounts):
    accounts.create_account("owner@example.com")
    assert accounts.find_account_by_contact("nobody@example.com") is None


def test_new_account_subscription_not_active(accounts):
    account_id = accounts.create_account("owner@example.com")
    assert accounts.is_subscription_active(account_id) is False


def test_set_subscription_active(accounts):
    account_id = accounts.create_account("owner@example.com")
    ok = accounts.set_subscription_status(account_id, STATUS_ACTIVE,
                                           stripe_customer_id="cus_123",
                                           stripe_subscription_id="sub_456")
    assert ok is True
    assert accounts.is_subscription_active(account_id) is True
    account = accounts.get_account(account_id)
    assert account["stripe_customer_id"] == "cus_123"
    assert account["stripe_subscription_id"] == "sub_456"


def test_set_subscription_lapsed(accounts):
    account_id = accounts.create_account("owner@example.com")
    accounts.set_subscription_status(account_id, STATUS_ACTIVE)
    accounts.set_subscription_status(account_id, STATUS_LAPSED)
    assert accounts.is_subscription_active(account_id) is False


def test_set_subscription_status_unknown_value_rejected(accounts):
    account_id = accounts.create_account("owner@example.com")
    with pytest.raises(ValueError):
        accounts.set_subscription_status(account_id, "totally_made_up_status")


def test_set_subscription_status_nonexistent_account_returns_false(accounts):
    assert accounts.set_subscription_status("does-not-exist", STATUS_ACTIVE) is False


def test_is_subscription_active_nonexistent_account_returns_false(accounts):
    assert accounts.is_subscription_active("does-not-exist") is False


def test_account_events_recorded(accounts):
    account_id = accounts.create_account("owner@example.com")
    accounts.set_subscription_status(account_id, STATUS_ACTIVE)
    account = accounts.get_account(account_id)
    kinds = [e["e"] for e in account["events"]]
    assert kinds == ["created", "subscription_active"]


# ---------------- Registry integration: owner_account_id ----------------

def test_issue_with_owner_account_id_stored(reg):
    cid, _, record = reg.issue("Acme Gym", "https://acme.example/checkin",
                                usage_modes=["authorize"], authorized_actions=["entry"],
                                owner_account_id="acct123")
    assert record["owner_account_id"] == "acct123"


def test_issue_without_owner_account_id_defaults_none(reg):
    cid, _, record = reg.issue("Acme", "https://acme.example", usage_modes=["verify"])
    assert record["owner_account_id"] is None


def test_owner_account_id_does_not_affect_verification(reg):
    """Confirms the field is purely a link, not a gate -- verify() doesn't
    care about it at all (enforcement belongs in app.py's issuance route,
    not the registry)."""
    cid, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"],
                          owner_account_id="acct123")
    v = reg.verify(cid)
    assert v.ok
    assert v.reason == "verified"


# ---------------- Cascading suspend/reinstate: the core business rules ----------------

def test_lapse_suspends_authorize_credential_owned_by_account(reg):
    cid, _, _ = reg.issue("Acme Gym", "https://acme.example/checkin",
                          usage_modes=["authorize"], authorized_actions=["entry"],
                          owner_account_id="acct123")
    suspended = reg.suspend_all_for_account("acct123")
    assert suspended == [cid]
    assert reg._store[cid]["status"] == "suspended"


def test_lapse_never_touches_free_verify_credential_same_account(reg):
    """The critical business-rule test: even if a "verify" credential
    somehow has the same owner_account_id (shouldn't happen via the normal
    issuance flow, but the registry-level enforcement must hold regardless
    of what upstream does), it must NEVER be suspended by account lapse."""
    cid_verify, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"],
                                 owner_account_id="acct123")
    cid_authorize, _, _ = reg.issue("Acme Gym", "https://acme.example/checkin",
                                    usage_modes=["authorize"], authorized_actions=["entry"],
                                    owner_account_id="acct123")
    suspended = reg.suspend_all_for_account("acct123")
    assert suspended == [cid_authorize]
    assert reg._store[cid_verify]["status"] == "active"  # untouched
    assert reg._store[cid_authorize]["status"] == "suspended"


def test_lapse_never_touches_free_verify_credential_no_account_at_all(reg):
    """The normal case: a free credential with owner_account_id=None must
    never be affected by ANY account's lapse."""
    cid_verify, _, _ = reg.issue("Acme", "https://acme.example", usage_modes=["verify"])
    reg.suspend_all_for_account("some-other-account")
    assert reg._store[cid_verify]["status"] == "active"


def test_lapse_never_touches_different_accounts_credentials(reg):
    cid_a, _, _ = reg.issue("Acme Gym", "https://acme.example/checkin",
                            usage_modes=["authorize"], authorized_actions=["entry"],
                            owner_account_id="acct-A")
    cid_b, _, _ = reg.issue("Beta Cinema", "https://beta.example/ticket",
                            usage_modes=["authorize"], authorized_actions=["entry"],
                            owner_account_id="acct-B")
    suspended = reg.suspend_all_for_account("acct-A")
    assert suspended == [cid_a]
    assert reg._store[cid_a]["status"] == "suspended"
    assert reg._store[cid_b]["status"] == "active"  # different account, untouched


def test_reactivation_reinstates_suspended_authorize_credentials(reg):
    cid, _, _ = reg.issue("Acme Gym", "https://acme.example/checkin",
                          usage_modes=["authorize"], authorized_actions=["entry"],
                          owner_account_id="acct123")
    reg.suspend_all_for_account("acct123")
    assert reg._store[cid]["status"] == "suspended"
    reinstated = reg.reinstate_all_for_account("acct123")
    assert reinstated == [cid]
    assert reg._store[cid]["status"] == "active"


def test_reactivation_never_touches_revoked_credential(reg):
    """Revocation is final regardless of billing status -- confirmed
    business rule, matches the existing reinstate()'s own rule."""
    cid, _, _ = reg.issue("Acme Gym", "https://acme.example/checkin",
                          usage_modes=["authorize"], authorized_actions=["entry"],
                          owner_account_id="acct123")
    reg.revoke(cid)
    reinstated = reg.reinstate_all_for_account("acct123")
    assert reinstated == []
    assert reg._store[cid]["status"] == "revoked"


def test_suspend_all_for_account_no_credentials_returns_empty_list(reg):
    assert reg.suspend_all_for_account("nonexistent-account") == []


def test_reinstate_all_for_account_no_credentials_returns_empty_list(reg):
    assert reg.reinstate_all_for_account("nonexistent-account") == []


def test_multiple_authorize_credentials_same_account_all_suspended(reg):
    cid1, _, _ = reg.issue("Acme Gym", "https://acme.example/gym",
                           usage_modes=["authorize"], authorized_actions=["entry"],
                           owner_account_id="acct123")
    cid2, _, _ = reg.issue("Acme Cinema", "https://acme.example/movie",
                           usage_modes=["authorize"], authorized_actions=["entry"],
                           owner_account_id="acct123")
    suspended = reg.suspend_all_for_account("acct123")
    assert set(suspended) == {cid1, cid2}


def test_already_suspended_credential_not_double_counted(reg):
    cid, _, _ = reg.issue("Acme Gym", "https://acme.example/checkin",
                          usage_modes=["authorize"], authorized_actions=["entry"],
                          owner_account_id="acct123")
    reg.suspend(cid)  # manually suspended first, outside the billing flow
    suspended = reg.suspend_all_for_account("acct123")
    assert suspended == []  # already suspended, not re-suspended/double-counted


def test_lapse_then_reactivation_full_cycle_signed_and_verifiable(reg):
    """End-to-end: confirms the correct state at each point in the cycle,
    and that the signature remains valid throughout (verify() checking the
    signature is exactly what proves that -- a bad_signature reason would
    mean the record was corrupted, whereas "suspended" is the expected,
    correct rejection reason for a suspended credential)."""
    cid, _, _ = reg.issue("Acme Gym", "https://acme.example/checkin",
                          usage_modes=["authorize"], authorized_actions=["entry"],
                          owner_account_id="acct123")
    reg.suspend_all_for_account("acct123")
    v_suspended = reg.verify(cid)
    assert not v_suspended.ok
    assert v_suspended.reason == "suspended"  # correctly rejected, not a signature failure
    reg.reinstate_all_for_account("acct123")
    v_reinstated = reg.verify(cid)
    assert v_reinstated.ok
    assert v_reinstated.reason == "verified"
