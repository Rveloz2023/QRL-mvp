"""
Tests for the Member Photo feature (2026-08-28): required for authorize-
mode (access-control) credentials, optional for verify-mode
(identification) credentials, captured at issuance time, served
separately from the QR image, and displayed on the resolver page for
staff to visually compare against the person presenting the credential.

See QRL_Architecture_Protocols_Scope_v1.docx Section 8 and
QRL_FrontDesk_Issuance_Procedure.docx for the design/rationale.
"""
import io
import re

import pytest

import app as appmod


@pytest.fixture
def client():
    appmod.app.config["TESTING"] = True
    appmod.limiter.reset()  # this file makes many /register/start calls;
                            # reset so it's isolated from other test files'
                            # cumulative rate-limit usage, same pattern as
                            # test_security.py's rate-limiter test.
    with appmod.app.test_client() as c:
        yield c


# A real, minimal, PIL-verifiable 10x10 PNG (generated via PIL itself).
REAL_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d494844520000000a0000000a0802000000025058ea"
    "0000001249444154789c63fccf800f30e1951db1d200412c0113b10a7313000000"
    "0049454e44ae426082"
)


def _csrf_token(client):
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


def test_authorize_mode_without_photo_succeeds(client):
    """Reversed 2026-08-28: photo is no longer mandatory for authorize
    mode -- it must behave the same as authenticate/verify here, issuing
    successfully with or without a photo."""
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "no-photo-test@example.com")
    r = client.post("/issue_form", data={
        "csrf_token": token, "kyc_proof": proof, "entity": "Downtown Gym",
        "destination": "https://example.com/checkin", "usage_modes": "authorize",
        "authorized_actions": "entry",
    }, content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()["has_photo"] is False


def test_authorize_mode_with_photo_succeeds(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "with-photo-test@example.com")
    r = client.post("/issue_form", data={
        "csrf_token": token, "kyc_proof": proof, "entity": "Downtown Gym",
        "destination": "https://example.com/checkin", "usage_modes": "authorize",
        "authorized_actions": "entry",
        "photo": (io.BytesIO(REAL_PNG), "member.png", "image/png"),
    }, content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)
    data = r.get_json()
    assert data["has_photo"] is True


def test_verify_mode_without_photo_succeeds(client):
    """The critical free-tier-unaffected test: identification credentials
    must issue successfully with NO photo at all."""
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "verify-no-photo@example.com")
    r = client.post("/issue_form", data={
        "csrf_token": token, "kyc_proof": proof, "entity": "Rafael Veloz",
        "destination": "https://example.com/card", "usage_modes": "verify",
    }, content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)
    data = r.get_json()
    assert data["has_photo"] is False


def test_verify_mode_with_optional_photo_succeeds(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "verify-with-photo@example.com")
    r = client.post("/issue_form", data={
        "csrf_token": token, "kyc_proof": proof, "entity": "Rafael Veloz",
        "destination": "https://example.com/card", "usage_modes": "verify",
        "photo": (io.BytesIO(REAL_PNG), "member.png", "image/png"),
    }, content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()["has_photo"] is True


def test_json_issue_endpoint_authorize_mode_now_works(client):
    """Reversed 2026-08-28: since photo is no longer mandatory for
    authorize-mode, the JSON /issue endpoint (which never supported file
    uploads) can issue authorize-mode credentials again, same as it
    always could for verify/authenticate."""
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "json-authorize-test@example.com")
    r = client.post("/issue", json={
        "kyc_proof": proof, "entity": "Downtown Gym", "destination": "https://example.com",
        "usage_modes": ["authorize"], "authorized_actions": ["entry"],
    })
    assert r.status_code == 200, r.get_data(as_text=True)


def test_json_issue_endpoint_verify_mode_still_works(client):
    """Confirms the block is scoped correctly -- verify-mode via the JSON
    API must be completely unaffected."""
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "json-verify-test@example.com")
    r = client.post("/issue", json={
        "kyc_proof": proof, "entity": "Acme", "destination": "https://example.com",
        "usage_modes": ["verify"],
    })
    assert r.status_code == 200, r.get_data(as_text=True)


def test_photo_served_at_its_own_url(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "photo-serve-test@example.com")
    issue = client.post("/issue_form", data={
        "csrf_token": token, "kyc_proof": proof, "entity": "Downtown Gym",
        "destination": "https://example.com/checkin", "usage_modes": "authorize",
        "authorized_actions": "entry",
        "photo": (io.BytesIO(REAL_PNG), "member.png", "image/png"),
    }, content_type="multipart/form-data")
    code_id = issue.get_json()["id"]
    r = client.get(f"/photo/{code_id}.png")
    assert r.status_code == 200
    assert r.mimetype == "image/png"


def test_photo_404_when_none_was_provided(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "photo-404-test@example.com")
    issue = client.post("/issue_form", data={
        "csrf_token": token, "kyc_proof": proof, "entity": "Acme",
        "destination": "https://example.com", "usage_modes": "verify",
    }, content_type="multipart/form-data")
    code_id = issue.get_json()["id"]
    r = client.get(f"/photo/{code_id}.png")
    assert r.status_code == 404


def test_resolver_page_includes_photo_img_tag_when_present(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "resolver-photo-test@example.com")
    issue = client.post("/issue_form", data={
        "csrf_token": token, "kyc_proof": proof, "entity": "Downtown Gym",
        "destination": "https://example.com/checkin", "usage_modes": "authorize",
        "authorized_actions": "entry",
        "photo": (io.BytesIO(REAL_PNG), "member.png", "image/png"),
    }, content_type="multipart/form-data")
    code_id = issue.get_json()["id"]
    r = client.get(f"/c/{code_id}")
    html = r.get_data(as_text=True)
    assert f"/photo/{code_id}.png" in html
    assert "<img" in html


def test_resolver_page_no_photo_tag_when_none_provided(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "resolver-no-photo-test@example.com")
    issue = client.post("/issue_form", data={
        "csrf_token": token, "kyc_proof": proof, "entity": "Acme",
        "destination": "https://example.com", "usage_modes": "verify",
    }, content_type="multipart/form-data")
    code_id = issue.get_json()["id"]
    r = client.get(f"/c/{code_id}")
    html = r.get_data(as_text=True)
    assert "<img" not in html


def test_resolver_page_shows_photo_even_when_revoked(client):
    """The specific design decision that matters most: staff need to see
    the photo precisely when the scan comes back red, to confirm who's
    actually standing there -- not just when everything's fine."""
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "revoked-photo-test@example.com")
    issue = client.post("/issue_form", data={
        "csrf_token": token, "kyc_proof": proof, "entity": "Downtown Gym",
        "destination": "https://example.com/checkin", "usage_modes": "authorize",
        "authorized_actions": "entry",
        "photo": (io.BytesIO(REAL_PNG), "member.png", "image/png"),
    }, content_type="multipart/form-data")
    code_id = issue.get_json()["id"]

    # revoke directly via the registry object the app already constructed,
    # avoiding needing to know the admin HTTP auth flow in this test file
    appmod.reg.revoke(code_id)

    r = client.get(f"/c/{code_id}")
    html = r.get_data(as_text=True)
    assert f"/photo/{code_id}.png" in html


def test_invalid_photo_file_rejected_with_clear_error(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "invalid-photo-test@example.com")
    fake = io.BytesIO(b"<html><script>alert(1)</script></html>")
    r = client.post("/issue_form", data={
        "csrf_token": token, "kyc_proof": proof, "entity": "Downtown Gym",
        "destination": "https://example.com/checkin", "usage_modes": "authorize",
        "authorized_actions": "entry",
        "photo": (fake, "member.png", "image/png"),
    }, content_type="multipart/form-data")
    assert r.status_code == 400
    assert "photo" in r.get_json()["error"].lower()
