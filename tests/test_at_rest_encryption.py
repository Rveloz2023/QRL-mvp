"""
AES-256-GCM at-rest encryption tests.

Proves, by actually running:
  1. Data saved via save_encrypted_json() is genuinely AES-256-GCM encrypted
     on disk -- not plaintext, not the old Fernet (AES-128) format -- and
     round-trips correctly through load_encrypted_json().
  2. The on-disk key material is truly 32 bytes (256 bits), not 16
     (Fernet/AES-128) or any other size.
  3. Tampering with the ciphertext on disk is detected (GCM's authentication
     tag catches modification) rather than silently returning garbage.
  4. Backward compatibility: a file encrypted with the OLD Fernet stop-gap
     still loads correctly (no data loss on upgrade), and the very next
     save rewrites it in the new AES-256-GCM format.
  5. Backward compatibility: legacy plaintext JSON (pre-dating any
     encryption) still loads correctly.
"""
import json
import os

import pytest
from cryptography.fernet import Fernet

from qrl_engine import security


def test_saved_file_is_not_plaintext_and_not_fernet(tmp_path):
    path = str(tmp_path / "store.json")
    key_path = str(tmp_path / "store.json.key")
    secret_data = {"entity": "Acme Corp", "destination": "https://acme.example/secret-path"}

    security.save_encrypted_json(path, key_path, secret_data)

    with open(path, "rb") as f:
        raw = f.read()

    # Not plaintext: the JSON content must not appear verbatim on disk.
    assert b"Acme Corp" not in raw
    assert b"secret-path" not in raw
    # Uses the new envelope, not the old Fernet format.
    assert raw.startswith(security._GCM_MAGIC)


def test_round_trip_returns_exact_original_data(tmp_path):
    path = str(tmp_path / "store.json")
    key_path = str(tmp_path / "store.json.key")
    original = {"a": 1, "b": ["x", "y", "z"], "nested": {"ok": True}}

    security.save_encrypted_json(path, key_path, original)
    loaded = security.load_encrypted_json(path, key_path, default=None)

    assert loaded == original


def test_key_material_is_genuinely_256_bits(tmp_path):
    path = str(tmp_path / "store.json")
    key_path = str(tmp_path / "store.json.key")

    security.save_encrypted_json(path, key_path, {"x": 1})

    aes_key_path = key_path + ".aes256"
    assert os.path.exists(aes_key_path)
    with open(aes_key_path, "rb") as f:
        key = f.read()
    assert len(key) == 32, f"expected a 256-bit (32-byte) key, got {len(key)} bytes"


def test_tampered_ciphertext_is_rejected(tmp_path):
    path = str(tmp_path / "store.json")
    key_path = str(tmp_path / "store.json.key")
    security.save_encrypted_json(path, key_path, {"entity": "Acme"})

    with open(path, "rb") as f:
        raw = bytearray(f.read())
    # Flip a byte in the ciphertext (well past the magic+nonce prefix).
    tamper_index = len(security._GCM_MAGIC) + security._GCM_NONCE_LEN + 2
    raw[tamper_index] ^= 0xFF
    with open(path, "wb") as f:
        f.write(bytes(raw))

    with pytest.raises(Exception):
        # GCM's authentication tag must cause this to fail, not return
        # silently-corrupted data.
        security.load_encrypted_json(path, key_path, default=None)


def test_legacy_fernet_file_still_loads_and_upgrades_on_next_save(tmp_path):
    """Simulates a file left over from the pre-2026-08-20 Fernet stop-gap:
    old Fernet key file present, old Fernet-encrypted data file present.
    Confirms it still reads correctly, then confirms the next save rewrites
    it in the new AES-256-GCM envelope."""
    path = str(tmp_path / "store.json")
    key_path = str(tmp_path / "store.json.key")

    # Recreate exactly what the OLD code path produced: a raw Fernet key
    # written straight to key_path (no .aes256 suffix), and Fernet-encrypted
    # JSON written straight to path.
    legacy_fernet_key = Fernet.generate_key()
    with open(key_path, "wb") as f:
        f.write(legacy_fernet_key)
    legacy_data = {"entity": "Legacy Co", "destination": "https://legacy.example"}
    legacy_ciphertext = Fernet(legacy_fernet_key).encrypt(json.dumps(legacy_data).encode())
    with open(path, "wb") as f:
        f.write(legacy_ciphertext)

    # Must still read correctly via the legacy Fernet path.
    loaded = security.load_encrypted_json(path, key_path, default=None)
    assert loaded == legacy_data

    # Next save must upgrade the file to the new AES-256-GCM envelope.
    security.save_encrypted_json(path, key_path, loaded)
    with open(path, "rb") as f:
        raw = f.read()
    assert raw.startswith(security._GCM_MAGIC)
    # And it must still round-trip correctly under the new format.
    reloaded = security.load_encrypted_json(path, key_path, default=None)
    assert reloaded == legacy_data


def test_legacy_plaintext_file_still_loads(tmp_path):
    """A file from before any at-rest encryption existed at all -- plain
    JSON on disk, no key file present yet."""
    path = str(tmp_path / "store.json")
    key_path = str(tmp_path / "store.json.key")
    legacy_data = {"entity": "Ancient Co"}
    with open(path, "w") as f:
        json.dump(legacy_data, f)

    loaded = security.load_encrypted_json(path, key_path, default=None)
    assert loaded == legacy_data


def test_env_var_key_is_used_when_set(tmp_path, monkeypatch):
    import base64
    raw_key = os.urandom(32)
    monkeypatch.setenv("QRL_AES256_KEY", base64.b64encode(raw_key).decode())

    path = str(tmp_path / "store.json")
    key_path = str(tmp_path / "store.json.key")  # no .aes256 file should be created
    security.save_encrypted_json(path, key_path, {"x": 1})

    assert not os.path.exists(key_path + ".aes256"), \
        "should not fall back to a key file when QRL_AES256_KEY env var is set"
    assert security.load_encrypted_json(path, key_path, default=None) == {"x": 1}


def test_wrong_env_key_length_raises_clear_error(monkeypatch, tmp_path):
    import base64
    monkeypatch.setenv("QRL_AES256_KEY", base64.b64encode(b"too-short-key").decode())
    path = str(tmp_path / "store.json")
    key_path = str(tmp_path / "store.json.key")
    with pytest.raises(ValueError, match="32 bytes"):
        security.save_encrypted_json(path, key_path, {"x": 1})
