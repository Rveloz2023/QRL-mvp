"""
Ed25519 key-rotation tests for the QRL registry.

Proves the rotation contract:
  - After rotating to a new signing key, records signed by the OLD key still
    verify when the old public key is listed in QRL_RETIRED_PUBKEYS.
  - Without the retired key, an old-key record no longer verifies (bad_signature).
  - New records are signed by the CURRENT key; a retired key can never sign.
"""
import os
import pytest
from qrl_engine.registry import Registry


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch):
    # local-JSON path, no live Supabase, deterministic authn secret
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.setenv("QRL_AUTHN_SECRET", "test-authn-secret")
    monkeypatch.delenv("QRL_RETIRED_PUBKEYS", raising=False)


def test_retired_key_still_verifies_after_rotation(tmp_path, monkeypatch):
    store = str(tmp_path / "store.json")
    keyA = str(tmp_path / "keyA.pem")
    keyB = str(tmp_path / "keyB.pem")

    # Key A issues a credential.
    regA = Registry(store_path=store, key_path=keyA)
    cid, _, _ = regA.issue("Acme", "https://a.example", usage_modes=["verify"])
    assert regA.verify(cid).ok
    pubA_hex = regA.issuer_pubkey_hex()

    # Rotate to a NEW key B (same store). Without retiring A, A's record fails.
    monkeypatch.delenv("QRL_RETIRED_PUBKEYS", raising=False)
    regB_noretire = Registry(store_path=store, key_path=keyB)
    assert regB_noretire.verify(cid).reason == "bad_signature"
    assert regB_noretire.issuer_pubkey_hex() != pubA_hex  # genuinely a different key

    # List A as retired -> A's record verifies again, under key B.
    monkeypatch.setenv("QRL_RETIRED_PUBKEYS", pubA_hex)
    regB = Registry(store_path=store, key_path=keyB)
    assert regB.verify(cid).ok, "retired key A must still verify an A-signed record"

    # New credentials are signed by the current key (B) and verify.
    cid2, _, _ = regB.issue("Beta", "https://b.example", usage_modes=["verify"])
    assert regB.verify(cid2).ok


def test_retired_key_cannot_sign(tmp_path, monkeypatch):
    store = str(tmp_path / "s.json")
    keyA = str(tmp_path / "a.pem")
    keyB = str(tmp_path / "b.pem")

    regA = Registry(store_path=store, key_path=keyA)
    pubA_hex = regA.issuer_pubkey_hex()

    # Key B (with A retired) issues a record -> signed by B, not A.
    monkeypatch.setenv("QRL_RETIRED_PUBKEYS", pubA_hex)
    regB = Registry(store_path=store, key_path=keyB)
    cid, _, _ = regB.issue("Gamma", "https://g.example")
    assert regB.verify(cid).ok

    # A registry holding ONLY key A must NOT verify B's record (retired keys
    # are verify-only; the current key did the signing).
    monkeypatch.delenv("QRL_RETIRED_PUBKEYS", raising=False)
    regA_only = Registry(store_path=store, key_path=keyA)
    assert regA_only.verify(cid).reason == "bad_signature"


def test_bad_retired_env_is_ignored(tmp_path, monkeypatch):
    # Garbage in QRL_RETIRED_PUBKEYS must not crash startup or verification.
    store = str(tmp_path / "s.json")
    keyA = str(tmp_path / "a.pem")
    monkeypatch.setenv("QRL_RETIRED_PUBKEYS", "not-hex, zzzz, ,deadbeef")
    reg = Registry(store_path=store, key_path=keyA)
    cid, _, _ = reg.issue("Delta", "https://d.example")
    assert reg.verify(cid).ok
