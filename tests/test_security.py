"""
Security hardening tests for QRL. These exercise the real Flask app through
its test client (no mocking), so a pass here means the protections actually
work end-to-end, not just that helper functions look right in isolation.

Run: PYTHONPATH=. python -m pytest tests/test_security.py -v
"""
from __future__ import annotations

import base64
import io
import json
import os
import re

import pytest
from PIL import Image

import app as appmod


@pytest.fixture
def client():
    appmod.app.config["TESTING"] = True
    with appmod.app.test_client() as c:
        yield c


def _csrf_token(client):
    # The intake/issuer tool moved from "/" (now the marketing homepage) to
    # "/app" when the marketing site was added; the CSRF meta tag lives there.
    r = client.get("/app")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    assert m, "csrf-token meta tag not found on intake page"
    return m.group(1)


def _get_kyc_proof(client, token, contact):
    r = client.post("/register/start", json={"contact": contact}, headers={"X-CSRFToken": token})
    assert r.status_code == 200, r.get_data(as_text=True)
    data = r.get_json()
    r = client.post(
        "/register/verify",
        json={"challenge_id": data["challenge_id"], "code": data["demo_code"]},
        headers={"X-CSRFToken": token},
    )
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()["kyc_proof"]


# ---------------------------------------------------------------------------
# 1. CSRF protection
# ---------------------------------------------------------------------------

def test_register_start_is_deliberately_csrf_exempt(client):
    """/register/start is a JSON fetch() endpoint with no ambient cookie auth,
    so classic CSRF ("browser silently rides along on a session cookie")
    doesn't apply to it -- see the @csrf.exempt comment in app.py. It was
    made exempt specifically to fix a live bug where long KYC sessions hit
    an expired/mismatched CSRF token ("CSRF validation failed: The CSRF
    token has expired") before the user finished verifying. This test
    guards that fix: if CSRF protection is ever re-added to this route by
    accident, this test starts failing and flags the regression."""
    r = client.post("/register/start", json={"contact": "nobody@example.com"})
    assert r.status_code == 200, r.get_data(as_text=True)


def test_register_start_bad_csrf_header_is_still_accepted(client):
    """Same reasoning as above: a garbage X-CSRFToken header must not break
    this endpoint, since CSRF checking is intentionally disabled here."""
    r = client.post(
        "/register/start",
        json={"contact": "nobody@example.com"},
        headers={"X-CSRFToken": "not-a-real-token"},
    )
    assert r.status_code == 200, r.get_data(as_text=True)


def test_issue_form_without_csrf_token_is_still_rejected(client):
    """Unlike /register/start, /issue_form is a real browser form POST (not
    a fetch() JSON API) and must keep requiring a valid CSRF token. This is
    the actual browser-facing-endpoint-without-CSRF-is-rejected coverage;
    see test_issue_form_without_csrf_token_is_rejected below for the full
    end-to-end version with a real KYC proof attached."""
    r = client.post("/issue_form", data={"entity": "NoCsrf", "destination": "https://example.com"})
    assert r.status_code in (400, 403), r.get_data(as_text=True)


def test_post_with_valid_csrf_token_is_accepted(client):
    token = _csrf_token(client)
    r = client.post(
        "/register/start", json={"contact": "nobody@example.com"}, headers={"X-CSRFToken": token}
    )
    assert r.status_code == 200


def test_issue_form_without_csrf_token_is_rejected(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "csrf-form-test@example.com")
    r = client.post(
        "/issue_form",
        data={
            # csrf_token deliberately omitted
            "kyc_proof": proof,
            "entity": "NoCsrfCo",
            "destination": "https://example.com",
        },
    )
    assert r.status_code in (400, 403)


# ---------------------------------------------------------------------------
# 2. Rate limiting
# ---------------------------------------------------------------------------

def test_rate_limiter_triggers_429_after_repeated_requests(client):
    """/issue is rate-limited (20/hour). Hammer it and confirm the limiter
    actually cuts us off with a 429, and that every response before that
    point was a normal (non-429) response."""
    appmod.limiter.reset()
    statuses = []
    for _ in range(25):
        r = client.post(
            "/issue",
            json={"kyc_proof": "invalid", "entity": "x", "destination": "https://x.example"},
        )
        statuses.append(r.status_code)
    assert 429 in statuses, f"rate limiter never triggered a 429; statuses={statuses}"
    first_429 = statuses.index(429)
    assert first_429 == 20, f"expected the 21st request (index 20) to be rate-limited; statuses={statuses}"
    assert all(s != 429 for s in statuses[:first_429])


# ---------------------------------------------------------------------------
# 3. Destination URL validation
# ---------------------------------------------------------------------------

def test_javascript_destination_url_is_rejected(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "xss-test@example.com")
    r = client.post(
        "/issue_form",
        data={
            "csrf_token": token,
            "kyc_proof": proof,
            "entity": "EvilCo",
            "destination": "javascript:alert(1)",
        },
    )
    assert r.status_code == 400, r.get_data(as_text=True)
    assert "destination" in r.get_json().get("error", "").lower()


def test_data_uri_destination_is_rejected(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "data-uri-test@example.com")
    r = client.post(
        "/issue_form",
        data={
            "csrf_token": token,
            "kyc_proof": proof,
            "entity": "EvilCo2",
            "destination": "data:text/html,<script>alert(1)</script>",
        },
    )
    assert r.status_code == 400


def test_file_scheme_destination_is_rejected(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "file-scheme-test@example.com")
    r = client.post(
        "/issue_form",
        data={
            "csrf_token": token,
            "kyc_proof": proof,
            "entity": "EvilCo3",
            "destination": "file:///etc/passwd",
        },
    )
    assert r.status_code == 400


def test_valid_https_destination_is_accepted(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "good-url-test@example.com")
    r = client.post(
        "/issue_form",
        data={
            "csrf_token": token,
            "kyc_proof": proof,
            "entity": "GoodCo",
            "destination": "https://example.com/ok",
        },
    )
    assert r.status_code == 200, r.get_data(as_text=True)


# ---------------------------------------------------------------------------
# 4. Logo upload validation
# ---------------------------------------------------------------------------

def test_oversized_logo_is_rejected(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "oversize-test@example.com")
    big = io.BytesIO(b"\x89PNG\r\n\x1a\n" + b"0" * (6 * 1024 * 1024))  # 6MB > 5MB cap
    r = client.post(
        "/issue_form",
        data={
            "csrf_token": token,
            "kyc_proof": proof,
            "entity": "BigLogoCo",
            "destination": "https://example.com/ok",
            "logo": (big, "logo.png", "image/png"),
        },
        content_type="multipart/form-data",
    )
    assert r.status_code == 400, r.get_data(as_text=True)
    assert "logo" in r.get_json().get("error", "").lower()


def test_fake_image_with_spoofed_png_extension_is_rejected(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "fake-image-test@example.com")
    fake = io.BytesIO(b"<html><script>alert(1)</script></html>")
    r = client.post(
        "/issue_form",
        data={
            "csrf_token": token,
            "kyc_proof": proof,
            "entity": "FakeLogoCo",
            "destination": "https://example.com/ok",
            "logo": (fake, "logo.png", "image/png"),
        },
        content_type="multipart/form-data",
    )
    assert r.status_code == 400, r.get_data(as_text=True)
    assert "logo" in r.get_json().get("error", "").lower()


# ---------------------------------------------------------------------------
# 5. Admin auth on /dashboard, /api/revoke, /dash/revoke
#    (previously these had NO authentication at all -- a real, flagged gap)
# ---------------------------------------------------------------------------

_ADMIN_USER = "test-admin"
_ADMIN_PASS = "test-admin-password-123"


def _basic_auth_header(user, password):
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


@pytest.fixture
def admin_env(monkeypatch):
    """Pin admin credentials to known values for the duration of a test,
    instead of relying on the randomly-generated per-process fallback."""
    monkeypatch.setenv("ADMIN_USER", _ADMIN_USER)
    monkeypatch.setenv("ADMIN_PASSWORD", _ADMIN_PASS)
    yield


def test_dashboard_without_auth_is_rejected(client, admin_env):
    r = client.get("/dashboard")
    assert r.status_code == 401
    assert "WWW-Authenticate" in r.headers


def test_dashboard_with_wrong_credentials_is_rejected(client, admin_env):
    r = client.get("/dashboard", headers=_basic_auth_header(_ADMIN_USER, "wrong-password"))
    assert r.status_code == 401


def test_dashboard_with_wrong_username_is_rejected(client, admin_env):
    r = client.get("/dashboard", headers=_basic_auth_header("not-the-admin", _ADMIN_PASS))
    assert r.status_code == 401


def test_dashboard_with_correct_credentials_succeeds(client, admin_env):
    r = client.get("/dashboard", headers=_basic_auth_header(_ADMIN_USER, _ADMIN_PASS))
    assert r.status_code == 200
    assert b"Issuer dashboard" in r.data


def test_api_revoke_without_auth_is_rejected(client, admin_env):
    # Even a nonexistent code_id must be rejected at the auth layer, before
    # any registry lookup happens.
    r = client.post("/api/revoke/does-not-exist")
    assert r.status_code == 401


def test_dash_revoke_without_auth_is_rejected(client, admin_env):
    # /dash/revoke is a browser-form POST, so it's CSRF-protected too; supply
    # a valid CSRF token so this test isolates the *admin-auth* gate
    # specifically (without it, CSRFProtect's before_request hook rejects
    # the request with 400 before it ever reaches the auth check -- that's
    # correct layering, just not what this test is checking).
    token = _csrf_token(client)
    r = client.post("/dash/revoke/does-not-exist", data={"csrf_token": token})
    assert r.status_code == 401


def test_api_revoke_with_correct_credentials_actually_revokes(client, admin_env):
    # Issue a real credential through the normal KYC-gated flow, then prove
    # an authenticated admin can revoke it and an unauthenticated caller can't.
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "admin-revoke-test@example.com")
    r = client.post(
        "/issue_form",
        data={
            "csrf_token": token,
            "kyc_proof": proof,
            "entity": "RevokeMeCo",
            "destination": "https://example.com/ok",
        },
    )
    assert r.status_code == 200, r.get_data(as_text=True)
    code_id = r.get_json()["id"]

    # unauthenticated revoke attempt must fail
    r = client.post(f"/api/revoke/{code_id}")
    assert r.status_code == 401

    # authenticated revoke succeeds
    r = client.post(f"/api/revoke/{code_id}", headers=_basic_auth_header(_ADMIN_USER, _ADMIN_PASS))
    assert r.status_code == 200
    assert r.get_json()["revoked"] is True

    # and the resolver now shows it as revoked (public route, no auth needed)
    r = client.get(f"/c/{code_id}")
    assert r.status_code == 200
    # NOTE: the resolver page now shows the specific dynamic authorization
    # state label ("Revoked") rather than a generic "NOT valid (reason)"
    # string -- see qrl_engine/authorization_state.py. This is the intended
    # behavior of the state-layer upgrade, not a regression.
    assert b"Revoked" in r.data


def test_real_png_logo_is_accepted(client):
    token = _csrf_token(client)
    proof = _get_kyc_proof(client, token, "real-logo-test@example.com")
    buf = io.BytesIO()
    Image.new("RGBA", (64, 64), (10, 20, 200, 255)).save(buf, format="PNG")
    buf.seek(0)
    r = client.post(
        "/issue_form",
        data={
            "csrf_token": token,
            "kyc_proof": proof,
            "entity": "RealLogoCo",
            "destination": "https://example.com/ok",
            "logo": (buf, "logo.png", "image/png"),
        },
        content_type="multipart/form-data",
    )
    assert r.status_code == 200, r.get_data(as_text=True)
