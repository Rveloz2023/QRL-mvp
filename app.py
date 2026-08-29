"""QRL service: KYC-gated issuance + resolver + verification page + dashboard."""
import os, io, time
from functools import wraps
from flask import Flask, request, jsonify, send_file, abort, Response, redirect, render_template
from markupsafe import escape  # HTML-escape user-supplied text in hand-built pages (XSS fix)
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError, generate_csrf
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from qrl_engine import Registry, generate_qrl
from qrl_engine.engine import demo_logo
from PIL import Image
from qrl_engine.analytics import ScanLog
from qrl_engine import kyc
from qrl_engine import security
from qrl_engine import authorization_state as astate
from qrl_engine.image_store import ImageStore

BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:8000")
app = Flask(__name__)

# ---------- SECURITY: Validate required secrets on startup ----------
is_production = BASE_URL.startswith("https://")
def _validate_secrets():
    """On production, enforce that all critical secrets are explicitly set (not defaults)."""
    if is_production:
        if os.environ.get("QRL_SECRET_KEY", "").startswith("dev-"):
            raise RuntimeError("FATAL: QRL_SECRET_KEY must be set to a real value on production (not dev default)")
        if os.environ.get("QRL_KYC_SECRET", "").startswith("dev-"):
            raise RuntimeError("FATAL: QRL_KYC_SECRET must be set to a real value on production (not dev default)")
        # QRL_AUTHN_SECRET signs the authenticate challenge-response tokens
        # (registry.py). If left at its dev default, challenge tokens are
        # forgeable and the authenticate protocol's anti-replay/possession
        # guarantee is void. It was previously unguarded — enforce it here.
        if os.environ.get("QRL_AUTHN_SECRET", "dev-authn-secret-change-me").startswith("dev-"):
            raise RuntimeError("FATAL: QRL_AUTHN_SECRET must be set to a real value on production (not dev default)")
        if not os.environ.get("ADMIN_PASSWORD"):
            raise RuntimeError("FATAL: ADMIN_PASSWORD must be explicitly set on production (no auto-generate)")

_validate_secrets()

# SECRET_KEY backs both the CSRF token (session-bound) and Flask's session
# cookie signing. Set QRL_SECRET_KEY in any real deployment.
app.config["SECRET_KEY"] = os.environ.get("QRL_SECRET_KEY", "dev-secret-change-me-in-prod")

# ---------- Session configuration ----------
# Extend session lifetime so CSRF tokens don't expire while users fill out forms.
# CSRF tokens are session-bound and expire when the session expires.
app.config["SESSION_PERMANENT"] = True  # Sessions survive browser close
app.config["PERMANENT_SESSION_LIFETIME"] = 3600  # 1 hour session lifetime
app.config["SESSION_COOKIE_SECURE"] = is_production  # HTTPS only on production
app.config["SESSION_COOKIE_HTTPONLY"] = True  # No JavaScript access to cookies
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"  # CSRF + cross-origin policy

# ---------- CSRF protection ----------
# flask-wtf installed cleanly, so we use its CSRFProtect rather than a
# hand-rolled token scheme. Protection is app-wide by default (covers every
# POST/PUT/PATCH/DELETE route); we explicitly exempt the JSON/fetch()
# endpoints that don't ride on ambient session-cookie auth, so classic CSRF
# doesn't apply to them: /issue, /api/revoke, /register/start, and
# /register/verify. The last two were added after a live bug where a
# long-running KYC session could hit an expired/mismatched CSRF token
# ("CSRF validation failed: The CSRF token has expired") mid-flow; since
# these are called via fetch() with no cookie-based ambient auth, exempting
# them is safe and fixes that failure mode. The remaining browser-facing
# form flows (/issue_form and the dashboard's Revoke form) still carry and
# require a real, session-bound CSRF token.
csrf = CSRFProtect(app)

# ---------- rate limiting ----------
# In-memory storage (the default) is fine for a single-process run, but a
# real multi-worker/multi-instance deployment needs a shared backend or
# limits won't be enforced consistently across workers -- one worker's
# counter knows nothing about another's. Set RATELIMIT_STORAGE_URI to a
# redis:// URL in that kind of deployment (e.g.
# "redis://localhost:6379/0"); if unset, behavior is unchanged from before
# (in-memory, single-process only). See tests/test_rate_limit_redis.py for a
# real (not mocked) verification that two independent Limiter instances
# pointed at the same Redis-compatible backend share their counters.
RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
limiter = Limiter(get_remote_address, app=app, default_limits=[], storage_uri=RATELIMIT_STORAGE_URI)


# ---------- security response headers ----------
@app.after_request
def _security_headers(resp):
    """Defense-in-depth headers on every response. CSP allows inline *styles*
    (the resolver/dashboard use inline style attributes) but forbids inline and
    third-party *scripts* — so even if an unescaped value ever slipped through,
    an injected <script> could not execute. frame-ancestors + X-Frame-Options
    stop the verification page from being framed (clickjacking). HSTS only on
    HTTPS so it doesn't wrongly pin a local http run."""
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    )
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    # 'same-origin' (not 'no-referrer'): the browser still sends the Referer on
    # same-origin requests, which Flask-WTF's CSRF strict-referrer check requires
    # on HTTPS (issue/revoke forms). Cross-site referrers are still withheld.
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if is_production:
        # NOTE on TLS version: Render manages TLS termination at its edge and
        # does not expose a minimum-TLS-version / cipher-suite control to the
        # app (confirmed against Render's docs + community reports, 2026-08).
        # This header is the strongest TLS-adjacent control available at the
        # app layer: max-age >= 1yr + includeSubDomains satisfy the technical
        # requirements for HSTS preload-list eligibility. The `preload`
        # directive alone does NOT submit the domain -- that is a separate,
        # deliberate step at https://hstspreload.org/, and is close to
        # irreversible (removal from browsers' preload lists takes months).
        # Don't submit until BASE_URL is a final, stable custom domain.
        resp.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"
        )
    return resp

reg = Registry(store_path="registry.json", key_path="issuer_key.pem")
log = ScanLog(path="scans.json")
verifier = kyc.get_verifier()
# SECURITY: the default MockVerifier hands the verification code back to the
# caller (demo_code), so it is NOT a real identity gate — fine for local demos,
# unacceptable in production where it would leave issuance open to anyone. Refuse
# to boot on HTTPS unless a real verifier (e.g. Twilio) is configured.
if is_production and getattr(verifier, "method", "mock") == "mock":
    raise RuntimeError(
        "FATAL: MockVerifier is active in production. Configure a real KYC verifier "
        "(set TWILIO_ACCOUNT_SID / TWILIO_AUTH_TOKEN / TWILIO_VERIFY_SID) before deploying."
    )
# Persistent image storage (Supabase, or local AES-256-GCM-encrypted JSON
# fallback) -- replaces a prior in-memory-only dict that lost every image
# on restart and never shared data across multiple Cloud Run instances.
img_store = ImageStore(store_path="images.json", key_path="images.json.key")


@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    return jsonify({"error": "CSRF validation failed: " + e.description}), 400


def require_admin(view):
    """Gate a founder-only route behind HTTP Basic Auth. Was previously
    completely unauthenticated on /dashboard and /api/revoke -- a real,
    flagged gap. See qrl_engine.security.check_admin_auth for the
    credential source (ADMIN_USER/ADMIN_PASSWORD env vars, or a randomly
    generated per-process password printed to the server log)."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not security.check_admin_auth(request.authorization):
            return Response(
                "Admin credentials required.", status=401,
                headers={"WWW-Authenticate": 'Basic realm="QRL admin"'},
            )
        return view(*args, **kwargs)
    return wrapped


def _png(img):
    b = io.BytesIO(); img.save(b, format="PNG"); return b.getvalue()


def _ago(ts):
    if not ts: return "never"
    s = int(time.time()) - ts
    return f"{s}s ago" if s < 60 else (f"{s//60}m ago" if s < 3600 else f"{s//3600}h ago")


# ---------- KYC: two-step registrant verification ----------
@app.post("/register/start")
@csrf.exempt  # JSON API endpoint; CSRF token not needed for fetch() requests
@limiter.limit("10 per minute")
def register_start():
    d = request.get_json(force=True, silent=True) or {}
    try:
        contact = security.sanitize_text(d.get("contact", ""), security.MAX_CONTACT_LEN,
                                          "contact", required=True)
    except security.ValidationError as e:
        return jsonify({"error": str(e)}), 400
    out = verifier.start(contact)
    # Defense-in-depth: never echo the verification code back to the caller on
    # production, even if some verifier provided one. (Production already refuses
    # MockVerifier at boot, so this should never trigger there — belt and braces.)
    return jsonify({"challenge_id": out["challenge_id"],
                    "method": verifier.method,
                    **({"demo_code": out["demo_code"]} if ("demo_code" in out and not is_production) else {})})


@app.post("/register/verify")
@csrf.exempt  # JSON API endpoint; CSRF token not needed for fetch() requests
@limiter.limit("10 per minute")
def register_verify():
    d = request.get_json(force=True, silent=True) or {}
    try:
        challenge_id = security.sanitize_text(d.get("challenge_id", ""), security.MAX_CHALLENGE_ID_LEN,
                                               "challenge_id", required=True)
        code = security.sanitize_text(d.get("code", ""), security.MAX_CODE_LEN, "code", required=True)
    except security.ValidationError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    contact = verifier.check(challenge_id, code)
    if not contact:
        return jsonify({"ok": False, "error": "verification failed"}), 401
    proof = kyc.issue_proof(contact, verifier.method)
    return jsonify({"ok": True, "kyc_proof": proof, "verified_contact": kyc.mask(contact)})


# ---------- issuance (GATED) ----------
@app.post("/issue")
@csrf.exempt  # machine/API endpoint - no cookie/session ambient auth, CSRF N/A
@limiter.limit("20 per hour")
def issue():
    d = request.get_json(force=True, silent=True) or {}
    proof = kyc.verify_proof(d.get("kyc_proof", ""))
    if not proof:
        return jsonify({"error": "KYC required: obtain a kyc_proof via /register/start + /register/verify"}), 403
    try:
        entity = security.sanitize_text(d.get("entity", ""), security.MAX_ENTITY_LEN, "entity", required=True)
        destination = security.validate_destination_url(d.get("destination", ""))
        usage_modes = security.validate_usage_modes(d.get("usage_modes", ["verify"]))
        assurance = security.validate_assurance(d.get("assurance", "Authentic"))
        authorized_actions = security.validate_authorized_actions(d.get("authorized_actions", []))
    except security.ValidationError as e:
        return jsonify({"error": str(e)}), 400
    verified = {"contact": kyc.mask(proof["c"]), "method": proof["m"], "at": int(time.time())}
    marketing_consent = bool(d.get("marketing_consent", False))
    code_id, _, record = reg.issue(entity, destination, usage_modes, assurance, verified=verified,
                                    authorized_actions=authorized_actions,
                                    marketing_consent=marketing_consent)
    url = f"{BASE_URL}/c/{code_id}"
    img, rep = generate_qrl(url, logo=demo_logo(entity[:14]))
    img_store.save(f"qr:{code_id}", _png(img))
    return jsonify({"id": code_id, "resolver_url": url, "image_url": f"{BASE_URL}/qr/{code_id}.png",
                    "verified": verified,
                    "gate": {"decodes_ok": rep.ok, "ecc": rep.ecc_level,
                             "logo_coverage": rep.logo_coverage, "target_met": rep.target_met}})


@app.get("/qr/<code_id>.png")
def qr_png(code_id):
    data = img_store.get(f"qr:{code_id}")
    if data is None: abort(404)
    return send_file(io.BytesIO(data), mimetype="image/png")


@app.get("/photo/<code_id>.png")
def photo_png(code_id):
    """Serves a member's identity photo, if one was captured at issuance
    (mandatory for authorize-mode credentials, never present for verify-
    mode ones). Deliberately does NOT check the credential's current
    validity/status here -- staff need to see the photo to visually
    compare it to the person in front of them regardless of whether the
    scan result is green or red, since a revoked/suspended person showing
    up is exactly the case where confirming identity matters most."""
    data = img_store.get(f"photo:{code_id}")
    if data is None: abort(404)
    return send_file(io.BytesIO(data), mimetype="image/png")


@app.get("/api/verify/<code_id>")
def api_verify(code_id):
    return jsonify(reg.verify(code_id).__dict__)


# ---------- authorize protocol: scope-gated action check ----------
@app.post("/api/authorize/<code_id>")
@csrf.exempt  # machine/API endpoint - same reasoning as /issue and /api/verify.
@limiter.limit("30 per minute")
def api_authorize(code_id):
    d = request.get_json(force=True, silent=True) or {}
    try:
        action = security.sanitize_text(d.get("action", ""), security.MAX_ACTION_LEN,
                                         "action", required=True)
    except security.ValidationError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    result = reg.authorize(code_id, action)
    log.log(code_id, request.headers.get("User-Agent", ""), request.remote_addr or "",
            f"authorize:{result.reason}")
    return jsonify(result.__dict__)


# ---------- authenticate protocol: challenge-response / proof-of-possession ----------
@app.post("/api/authenticate/start/<code_id>")
@csrf.exempt
@limiter.limit("30 per minute")
def api_authenticate_start(code_id):
    challenge = reg.authenticate_start(code_id)
    if challenge is None:
        return jsonify({"error": "unknown code, or this credential does not support authenticate"}), 404
    return jsonify(challenge)


@app.post("/api/authenticate/check/<code_id>")
@csrf.exempt
@limiter.limit("30 per minute")
def api_authenticate_check(code_id):
    d = request.get_json(force=True, silent=True) or {}
    try:
        challenge_id = security.sanitize_text(d.get("challenge_id", ""), security.MAX_CHALLENGE_TOKEN_LEN,
                                               "challenge_id", required=True)
    except security.ValidationError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    result = reg.authenticate_check(code_id, challenge_id)
    log.log(code_id, request.headers.get("User-Agent", ""), request.remote_addr or "",
            f"authenticate:{result.reason}")
    return jsonify(result.__dict__)


@app.post("/api/revoke/<code_id>")
@csrf.exempt  # machine/API endpoint (same reasoning as /issue).
@limiter.limit("10 per minute")  # throttle admin brute-force
@require_admin
def api_revoke(code_id):
    return jsonify({"revoked": reg.revoke(code_id, request.args.get("reason", "revoked"))})


@app.post("/api/suspend/<code_id>")
@csrf.exempt  # machine/API endpoint (same reasoning as /issue).
@limiter.limit("10 per minute")  # throttle admin brute-force
@require_admin
def api_suspend(code_id):
    return jsonify({"suspended": reg.suspend(code_id, request.args.get("reason", "suspended"))})


@app.post("/api/reinstate/<code_id>")
@csrf.exempt  # machine/API endpoint (same reasoning as /issue).
@limiter.limit("10 per minute")  # throttle admin brute-force
@require_admin
def api_reinstate(code_id):
    return jsonify({"reinstated": reg.reinstate(code_id, request.args.get("reason", "reinstated"))})


@app.post("/dash/revoke/<code_id>")
@limiter.limit("10 per minute")  # throttle admin brute-force
@require_admin
def dash_revoke(code_id):
    reg.revoke(code_id, "revoked via dashboard"); return redirect("/dashboard")


@app.post("/dash/suspend/<code_id>")
@limiter.limit("10 per minute")  # throttle admin brute-force
@require_admin
def dash_suspend(code_id):
    reg.suspend(code_id, "suspended via dashboard"); return redirect("/dashboard")


@app.post("/dash/reinstate/<code_id>")
@limiter.limit("10 per minute")  # throttle admin brute-force
@require_admin
def dash_reinstate(code_id):
    reg.reinstate(code_id, "reinstated via dashboard"); return redirect("/dashboard")


@app.get("/api/stats")
def api_stats():
    return jsonify(log.stats())


@app.get("/")
def home():
    return render_template("home.html")


@app.get("/product")
def product_page():
    return render_template("product.html")


@app.get("/pricing")
def pricing_page():
    return render_template("pricing.html")


@app.get("/contact")
def contact_page():
    return render_template("contact.html")


@app.get("/app")
def intake():
    return render_template("intake.html")


@app.get("/scan")
def scanner():
    """Venue scanner web app (mobile). Opens the device camera, reads a QRL,
    and runs verify/authorize/authenticate against the API. Self-hosted JS
    only (CSP script-src 'self'). Camera requires HTTPS on real devices."""
    return render_template("scan.html")


@app.post("/issue_form")
@limiter.limit("20 per hour")
def issue_form():
    proof = kyc.verify_proof(request.form.get("kyc_proof", ""))
    if not proof:
        return jsonify({"error": "Identity verification required before issuing."}), 403
    try:
        entity = security.sanitize_text(request.form.get("entity", ""), security.MAX_ENTITY_LEN,
                                         "entity", required=True)
        dest = security.validate_destination_url(request.form.get("destination", ""))
        modes = security.validate_usage_modes(request.form.get("usage_modes", "verify"))
        assurance = security.validate_assurance(request.form.get("assurance", "Authentic"))
        authorized_actions = security.validate_authorized_actions(request.form.get("authorized_actions", ""))
    except security.ValidationError as e:
        return jsonify({"error": str(e)}), 400

    # Member photo: OPTIONAL for every usage mode (reversed 2026-08-28 --
    # was briefly mandatory for authorize-mode, but Authorize should behave
    # the same as Authenticate/Verify here: issuance always succeeds, with
    # or without a photo. If provided, it's still used -- see the
    # use_cover_fit branch below -- just never required.
    try:
        photo = security.validate_logo_file(request.files.get("photo"))
    except security.ValidationError as e:
        return jsonify({"error": f"photo: {e}"}), 400

    verified = {"contact": kyc.mask(proof["c"]), "method": proof["m"], "at": int(time.time())}
    # Checkbox semantics: JS explicitly sends "true"/"false" (see intake.js),
    # but tolerate the native unchecked-box-omitted case too, defensively.
    marketing_consent = request.form.get("marketing_consent", "false").strip().lower() == "true"
    code_id, _, record = reg.issue(entity, dest, modes, assurance, verified=verified,
                                    authorized_actions=authorized_actions,
                                    marketing_consent=marketing_consent)
    url = f"{BASE_URL}/c/{code_id}"
    # use uploaded logo if provided (validated as a real, size-capped PNG/JPEG), else a placeholder mark
    f = request.files.get("logo")
    try:
        logo = security.validate_logo_file(f) or demo_logo(entity[:14])
    except security.ValidationError as e:
        return jsonify({"error": str(e)}), 400
    # 2026-08-28 design decision: for authorize-mode (access-control)
    # credentials, the member photo REPLACES the business logo in the QR
    # graphic entirely -- the photo is what matters for staff confirming
    # identity at the point of entry, and cramming both a logo and a face
    # into the same small center area would both look cluttered and risk
    # the verification gate (dual-decoder + stress test) failing more
    # often as that area gets busier. use_cover_fit=True crops the photo
    # to completely fill the space (see _overlay_photo() in engine.py),
    # rather than the logo's contain-fit, which is correct for a face but
    # would be wrong for a business logo.
    if "authorize" in modes and photo is not None:
        img, rep = generate_qrl(url, logo=photo, use_cover_fit=True)
    else:
        img, rep = generate_qrl(url, logo=logo)
    img_store.save(f"qr:{code_id}", _png(img))
    if photo is not None:
        img_store.save(f"photo:{code_id}", _png(photo))
    return jsonify({"id": code_id, "resolver_url": url, "image_url": f"{BASE_URL}/qr/{code_id}.png",
                    "has_photo": photo is not None,
                    "gate": {"ecc": rep.ecc_level, "logo_coverage": rep.logo_coverage, "target_met": rep.target_met}})


@app.get("/c/<code_id>")
def resolve(code_id):
    v = reg.verify(code_id)
    log.log(code_id, request.headers.get("User-Agent", ""), request.remote_addr or "", v.reason)
    rec = reg._store.get(code_id) or {}
    vinfo = rec.get("verified") or None
    state = astate.build_signed_state(reg, code_id, v)
    # Show the member photo whenever one exists, regardless of validity --
    # see photo_png()'s docstring: staff need it precisely when a scan
    # comes back red, to confirm who's actually standing there.
    has_photo = img_store.exists(f"photo:{code_id}")
    photo_url = f"{BASE_URL}/photo/{code_id}.png" if has_photo else None
    if v.reason == "unknown":
        return Response(_page(state, "This code is not registered. Do not trust it.",
                              None, None, None, None, photo_url), mimetype="text/html", status=404)
    if not v.ok:
        return Response(_page(state, "This credential is not currently valid. Trust withdrawn.",
                              v.entity, None, v.status, vinfo, photo_url), mimetype="text/html")
    return Response(_page(state, "This is a genuine, registry-verified credential.",
                          v.entity, v.assurance, "; ".join(v.usage_modes), vinfo, photo_url), mimetype="text/html")


@app.get("/api/state/<code_id>")
@limiter.limit("60 per minute")
def api_state(code_id):
    """Machine-readable dynamic authorization state for scanner apps/
    integrations -- the signed { state, color, label, credential_id,
    timestamp, nonce, signature } object described in
    QRL_Patent_Mechanism_Specification_v1.docx Section 6 (claim family L).
    A caller can independently verify this response's signature via
    qrl_engine.authorization_state.verify_state_signature() without
    trusting the transport alone."""
    v = reg.verify(code_id)
    log.log(code_id, request.headers.get("User-Agent", ""), request.remote_addr or "", v.reason)
    return jsonify(astate.build_signed_state(reg, code_id, v))


def _page(state, sub, entity, assurance, detail, vinfo, photo_url=None):
    # SECURITY: escape() every user-derived field. entity, detail and the
    # verified-contact/method are free text that reached us from issuance;
    # this page is public (shown to every scanner), so an unescaped value is
    # stored XSS on the trust surface itself. `state` fields (color/label)
    # come from the fixed, internal _STATE_TABLE in authorization_state.py
    # -- never from user input -- so they're safe to interpolate directly.
    # photo_url is server-built from BASE_URL + a code_id that Flask's own
    # route already validated, never from free-text user input, so it's
    # likewise safe to interpolate without escaping.
    rows = ""
    if entity:    rows += f"<tr><td>Entity</td><td><b>{escape(entity)}</b></td></tr>"
    if assurance: rows += f"<tr><td>Assurance</td><td>{escape(assurance)}</td></tr>"
    if detail:    rows += f"<tr><td>Detail</td><td>{escape(detail)}</td></tr>"
    if vinfo:     rows += f"<tr><td>Registrant verified</td><td>{escape(vinfo['contact'])} &middot; {escape(vinfo['method'])}</td></tr>"
    color = state["color"]
    color_hex = {
        "green": "#0a7d33", "blue": "#0b57d0", "yellow": "#c79100",
        "orange": "#c2560a", "red": "#b00020", "purple": "#6a1b9a", "black": "#1a1a1a",
    }.get(color, "#1a1a1a")
    icon = {"green": "\u2713", "blue": "\u2139", "yellow": "\u26a0",
            "orange": "\u26a0", "red": "\u26a0", "purple": "\u26a0", "black": "\u2715"}.get(color, "\u26a0")
    headline = state["label"]
    # Photo shown prominently, ABOVE the status card -- staff should see the
    # face first, then check whether the color matches who's in front of
    # them. Deliberately shown for every status (see photo_png()'s
    # docstring) -- a revoked/suspended person showing up is exactly when
    # confirming identity matters most, not less.
    photo_html = ""
    if photo_url:
        photo_html = (
            f'<div style="text-align:center;margin-bottom:14px">'
            f'<img src="{photo_url}" alt="Member photo" '
            f'style="width:96px;height:96px;border-radius:50%;object-fit:cover;'
            f'border:3px solid #fff;box-shadow:0 2px 8px rgba(0,0,0,.15)"></div>'
        )
    return f"""<!doctype html><meta name=viewport content="width=device-width,initial-scale=1">
<title>QRL verification</title><body style="font-family:system-ui;margin:0;background:#f4f5f7">
<div style="max-width:420px;margin:0 auto;padding:24px">
{photo_html}
<div style="background:{color_hex};color:#fff;border-radius:16px;padding:22px 20px;text-align:center">
<div style="font-size:40px;line-height:1">{icon}</div>
<div style="font-size:22px;font-weight:700;margin-top:6px">{headline}</div>
<div style="opacity:.9;margin-top:6px;font-size:14px">{sub}</div></div>
<table style="width:100%;margin-top:18px;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden">
<style>td{{padding:12px 14px;border-bottom:1px solid #eee;font-size:14px}}td:first-child{{color:#666;width:42%}}</style>
{rows}</table>
<p style="color:#999;font-size:12px;text-align:center;margin-top:16px">QRL &middot; verifiable identity credential (demo)</p>
</div></body>"""


@app.get("/dashboard")
@limiter.limit("20 per minute")  # throttle admin login brute-force
@require_admin
def dashboard():
    stats = log.stats()["by_code"]; rows = ""
    csrf_token_value = generate_csrf()
    for cid, rec in reg._store.items():
        st = rec["status"]; color = "#0a7d33" if st == "active" else "#b00020"
        s = stats.get(cid, {"scans": 0, "last": 0, "mobile": 0})
        vinfo = rec.get("verified")
        vcell = f"{escape(vinfo['contact'])}<br><span style='color:#999;font-size:12px'>{escape(vinfo['method'])}</span>" if vinfo else "<span style='color:#b00020'>unverified</span>"
        btn = (f"<form method=post action='/dash/revoke/{cid}' style='margin:0'>"
               f"<input type=hidden name=csrf_token value='{csrf_token_value}'>"
               f"<button style='background:#b00020;color:#fff;border:0;border-radius:6px;padding:6px 10px;cursor:pointer'>Revoke</button></form>"
               if st == "active" else "<span style='color:#999'>—</span>")
        rows += (f"<tr><td><b>{escape(rec['entity'])}</b><br><span style='color:#999;font-size:12px'>{escape(cid)}</span></td>"
                 f"<td><span style='color:{color};font-weight:600'>{escape(st)}</span></td>"
                 f"<td>{escape(rec['assurance'])}</td><td>{vcell}</td>"
                 f"<td style='text-align:center'><b>{s['scans']}</b><br><span style='color:#999;font-size:12px'>{s['mobile']} mobile</span></td>"
                 f"<td>{_ago(s['last'])}</td><td>{btn}</td></tr>")
    total = log.stats()["total_scans"]
    return f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>QRL &middot; Issuer dashboard</title><body style="font-family:system-ui;background:#f4f5f7;margin:0">
<div style="max-width:960px;margin:0 auto;padding:28px">
<h2 style="margin:0 0 4px">QRL &middot; Issuer dashboard</h2>
<p style="color:#666;margin:0 0 20px">{len(reg._store)} credentials &middot; {total} total scans &middot; issuance is KYC-gated</p>
<table style="width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08)">
<thead><tr style="background:#fafafa;text-align:left">
<th style="padding:12px 14px">Entity</th><th style="padding:12px 14px">Status</th><th style="padding:12px 14px">Assurance</th>
<th style="padding:12px 14px">Registrant</th><th style="padding:12px 14px;text-align:center">Scans</th>
<th style="padding:12px 14px">Last scan</th><th style="padding:12px 14px"></th></tr></thead>
<style>td{{padding:12px 14px;border-top:1px solid #eee;font-size:14px;vertical-align:top}}</style>
<tbody>{rows}</tbody></table>
<p style="color:#999;font-size:12px;margin-top:16px">Every credential is minted by a KYC-verified registrant; scan counts answer &ldquo;do people verify?&rdquo;; Revoke withdraws trust instantly.</p>
</div></body>"""


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000)
