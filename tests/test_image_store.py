"""
Tests for qrl_engine/image_store.py.

The real-world bug this fixes: images were stored only in an in-memory
Python dict, so a Cloud Run restart or a second instance handling a
request would never see an image saved by another instance/process. These
tests prove persistence across separate ImageStore objects (simulating
separate processes/instances), not just that save()/get() work within a
single object's lifetime.
"""
import pytest

from qrl_engine.image_store import ImageStore


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    return ImageStore(store_path=str(tmp_path / "images.json"), key_path=str(tmp_path / "images.json.key"))


# A minimal real PNG (1x1 transparent pixel) -- genuine binary image bytes,
# not an arbitrary placeholder, so base64 round-tripping is meaningfully tested.
REAL_PNG_BYTES = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4"
    "890000000a49444154789c6360000002000100feff030000000049454e44ae42"
    "6082"
)


def test_save_and_get_round_trip(store):
    store.save("qr:abc123", REAL_PNG_BYTES)
    result = store.get("qr:abc123")
    assert result == REAL_PNG_BYTES


def test_get_nonexistent_key_returns_none(store):
    assert store.get("qr:does-not-exist") is None


def test_exists_true_after_save(store):
    store.save("qr:abc123", REAL_PNG_BYTES)
    assert store.exists("qr:abc123") is True


def test_exists_false_before_save(store):
    assert store.exists("qr:never-saved") is False


def test_different_kinds_dont_collide(store):
    """qr: and photo: prefixed keys for the same code_id must be
    independent -- this is the whole point of the namespacing scheme."""
    qr_bytes = REAL_PNG_BYTES
    photo_bytes = REAL_PNG_BYTES + b"\x00extra"  # deliberately different bytes
    store.save("qr:abc123", qr_bytes)
    store.save("photo:abc123", photo_bytes)
    assert store.get("qr:abc123") == qr_bytes
    assert store.get("photo:abc123") == photo_bytes


def test_delete_removes_key(store):
    store.save("qr:abc123", REAL_PNG_BYTES)
    assert store.delete("qr:abc123") is True
    assert store.get("qr:abc123") is None


def test_delete_nonexistent_key_returns_false(store):
    assert store.delete("qr:never-existed") is False


# ---------------- The critical cross-instance persistence test ----------------

def test_survives_across_separate_instances_same_process(tmp_path, monkeypatch):
    """Simulates a Cloud Run restart/redeploy: save via one ImageStore
    object, discard it entirely, construct a brand new one pointed at the
    same store file, confirm the image is still there. This is exactly
    the scenario that was broken before this module existed (the old
    in-memory _images dict would have been empty on the new instance)."""
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    store_path = str(tmp_path / "images.json")
    key_path = str(tmp_path / "images.json.key")

    store1 = ImageStore(store_path=store_path, key_path=key_path)
    store1.save("qr:persistent-test", REAL_PNG_BYTES)
    del store1  # simulate the old process/instance going away entirely

    store2 = ImageStore(store_path=store_path, key_path=key_path)
    result = store2.get("qr:persistent-test")
    assert result == REAL_PNG_BYTES, "image must survive across separate ImageStore instances (simulating a restart)"


def test_two_instances_simulating_multi_instance_cloud_run(tmp_path, monkeypatch):
    """A slightly different angle on the same real-world requirement:
    two ImageStore objects existing SIMULTANEOUSLY (as two Cloud Run
    instances would), one writes, the other -- constructed fresh after
    the write -- must be able to read it."""
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    store_path = str(tmp_path / "images.json")
    key_path = str(tmp_path / "images.json.key")

    instance_a = ImageStore(store_path=store_path, key_path=key_path)
    instance_a.save("qr:multi-instance-test", REAL_PNG_BYTES)

    instance_b = ImageStore(store_path=store_path, key_path=key_path)
    assert instance_b.get("qr:multi-instance-test") == REAL_PNG_BYTES
