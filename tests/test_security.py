"""
Security hardening tests for QRL. These exercise the real Flask app through
its test client (no mocking), so a pass here means the protections actually
work end-to-end, not just that helper functions look right in isolation.

Run: PYTHONPATH=. python -m pytest tests/test_security.py -v
"""
from __future__ import annotations

import io
import json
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
    r = client.get("/")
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

def test_post_without_csrf_token_is_rejected(client):
    """A POST to a browser-facing endpoint with no CSRF token must be rejected."""
    r = client.post("/register/start", json={"contact": "nobody@example.com"})
    assert r.status_code in (400, 403), r.get_data(as_text=True)
    body = r.get_json()
    assert body is not None
    assert "csrf" in json.dumps(body).lower()


def test_post_with_bad_csrf_token_is_rejected(client):
    r = client.post(
        "/register/start",
        json={"contact": "nobody@example.com"},
        headers={"X-CSRFToken": "not-a-real-token"},
    )
    assert r.status_code in (400, 403)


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
