"""Phase 1 gate tests. Run: pytest -q"""
import os, tempfile
from qrl_engine import generate_qrl, decode_image, Registry
from qrl_engine.engine import demo_logo


def test_plain_code_decodes_to_payload():
    payload = "https://res.qrl.example/c/abc123"
    img, rep = generate_qrl(payload, logo=None)
    assert rep.ok and rep.target_met
    assert decode_image(img) == payload


def test_branded_code_still_decodes():
    payload = "https://res.qrl.example/c/brand01"
    img, rep = generate_qrl(payload, logo=demo_logo("A"), target_coverage=0.10)
    assert rep.ok
    assert decode_image(img) == payload
    assert rep.logo_coverage > 0.0


def test_registry_issue_verify_revoke_cycle():
    with tempfile.TemporaryDirectory() as d:
        reg = Registry(os.path.join(d, "s.json"), os.path.join(d, "k.pem"))
        code_id, url, _ = reg.issue("Acme", "https://acme.example", ["authorize"], "Trusted")
        v = reg.verify(code_id)
        assert v.ok and v.reason == "verified" and v.entity == "Acme"
        assert reg.revoke(code_id) is True
        v2 = reg.verify(code_id)
        assert v2.ok is False and v2.reason == "revoked"


def test_unknown_id_fails():
    with tempfile.TemporaryDirectory() as d:
        reg = Registry(os.path.join(d, "s.json"), os.path.join(d, "k.pem"))
        assert reg.verify("nope").ok is False
        assert reg.verify("nope").reason == "unknown"


def test_tampered_record_fails_signature():
    with tempfile.TemporaryDirectory() as d:
        reg = Registry(os.path.join(d, "s.json"), os.path.join(d, "k.pem"))
        code_id, _, _ = reg.issue("Acme", "https://acme.example")
        reg._store[code_id]["destination"] = "https://evil.example"
        v = reg.verify(code_id)
        assert v.ok is False and v.reason == "bad_signature"
