"""
Tests for the QRL_ISSUER_PRIVATE_KEY env var support in
Registry._load_or_create_key().

The real-world scenario this defends against: on Cloud Run (or any
stateless/autoscaled host), a brand new container instance starts with NO
local disk state. Without this env var, that instance would silently
generate its OWN random signing key -- meaning a credential signed by
"instance A" would fail to verify when a scan happens to land on
"instance B". These tests prove that scenario is actually fixed, not just
that the code runs without error.
"""
import base64
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from qrl_engine.registry import Registry


def _fresh_env_key() -> str:
    k = Ed25519PrivateKey.generate()
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption())
    return base64.b64encode(pem).decode()


def test_two_separate_registry_instances_share_key_via_env_var(tmp_path, monkeypatch):
    """The core Cloud Run scenario: two Registry objects, constructed with
    DIFFERENT local store/key paths (simulating two container instances
    with no shared disk), but the SAME env var -- a record signed by one
    must verify correctly on the other."""
    monkeypatch.setenv("QRL_ISSUER_PRIVATE_KEY", _fresh_env_key())
    monkeypatch.setenv("QRL_AUTHN_SECRET", "test-secret")
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    # "Instance A" -- its own store/key file paths, nobody else can see these.
    instance_a = Registry(store_path=str(tmp_path / "a" / "registry.json"),
                           key_path=str(tmp_path / "a" / "issuer_key.pem"))
    cid, _, record = instance_a.issue("Acme", "https://acme.example", usage_modes=["verify"])

    # "Instance B" -- completely separate paths, as if it's a different
    # container that never saw instance A's filesystem at all.
    instance_b = Registry(store_path=str(tmp_path / "b" / "registry.json"),
                           key_path=str(tmp_path / "b" / "issuer_key.pem"))
    # Manually hand instance B the record instance A produced (simulating
    # Supabase/shared DB delivering the same record to a different instance).
    instance_b._store[cid] = record
    v = instance_b.verify(cid)
    assert v.ok, "Instance B must be able to verify a record signed by instance A when they share QRL_ISSUER_PRIVATE_KEY"
    assert v.reason == "verified"


def test_without_env_var_two_instances_get_different_keys(tmp_path, monkeypatch):
    """Confirms the OLD broken behavior this fix addresses: without the env
    var, two instances with separate key file paths get DIFFERENT random
    keys, and a record signed by one does NOT verify on the other. This is
    the failure mode QRL_ISSUER_PRIVATE_KEY exists to prevent."""
    monkeypatch.delenv("QRL_ISSUER_PRIVATE_KEY", raising=False)
    monkeypatch.setenv("QRL_AUTHN_SECRET", "test-secret")
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    instance_a = Registry(store_path=str(tmp_path / "a" / "registry.json"),
                           key_path=str(tmp_path / "a" / "issuer_key.pem"))
    cid, _, record = instance_a.issue("Acme", "https://acme.example", usage_modes=["verify"])

    instance_b = Registry(store_path=str(tmp_path / "b" / "registry.json"),
                           key_path=str(tmp_path / "b" / "issuer_key.pem"))
    instance_b._store[cid] = record
    v = instance_b.verify(cid)
    assert not v.ok
    assert v.reason == "bad_signature"


def test_env_var_key_survives_registry_restart_same_process(tmp_path, monkeypatch):
    """Simulates a redeploy: construct a Registry, issue a credential,
    throw the Registry object away, construct a brand new one (as a
    redeploy would), confirm the old credential still verifies."""
    monkeypatch.setenv("QRL_ISSUER_PRIVATE_KEY", _fresh_env_key())
    monkeypatch.setenv("QRL_AUTHN_SECRET", "test-secret")
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)

    store_path = str(tmp_path / "registry.json")
    key_path = str(tmp_path / "issuer_key.pem")  # deliberately never written to when env var is set

    reg1 = Registry(store_path=store_path, key_path=key_path)
    cid, _, _ = reg1.issue("Acme", "https://acme.example", usage_modes=["verify"])
    import os
    assert not os.path.exists(key_path), "must not fall back to writing a key file when the env var is set"

    # Simulate "redeploy": brand new Registry object, same store file (as
    # Supabase would provide), no in-memory state carried over.
    reg2 = Registry(store_path=store_path, key_path=key_path)
    v = reg2.verify(cid)
    assert v.ok
    assert v.reason == "verified"


def test_malformed_env_var_raises_clear_error(monkeypatch, tmp_path):
    monkeypatch.setenv("QRL_ISSUER_PRIVATE_KEY", base64.b64encode(b"not a real PEM key").decode())
    with pytest.raises(Exception):
        Registry(store_path=str(tmp_path / "registry.json"), key_path=str(tmp_path / "k.pem"))


def test_non_ed25519_key_type_rejected_with_clear_error(monkeypatch, tmp_path):
    """Guards against someone accidentally supplying, say, an RSA key --
    must fail with a clear, actionable message, not a confusing downstream
    AttributeError."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
    monkeypatch.setenv("QRL_ISSUER_PRIVATE_KEY", base64.b64encode(pem).decode())
    with pytest.raises(ValueError, match="Ed25519"):
        Registry(store_path=str(tmp_path / "registry.json"), key_path=str(tmp_path / "k.pem"))
