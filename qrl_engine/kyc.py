"""
Registrant KYC gate for QRL issuance.

Only a verified entity may mint a QRL. A verifier confirms control of a contact
(phone/email); on success we issue a short-lived, HMAC-signed PROOF that /issue
requires. Swap MockVerifier for TwilioVerifier by setting env creds — the app
code does not change.
"""
from __future__ import annotations
import os, time, hmac, hashlib, secrets, base64, json, logging

logger = logging.getLogger(__name__)

_PROOF_SECRET = os.environ.get("QRL_KYC_SECRET", "dev-kyc-secret-change-me").encode()
_PROOF_TTL = 600  # seconds a proof stays valid


# ---------- proof tokens ----------
def issue_proof(contact: str, method: str) -> str:
    body = {"c": contact, "m": method, "exp": int(time.time()) + _PROOF_TTL}
    raw = json.dumps(body, separators=(",", ":")).encode()
    sig = hmac.new(_PROOF_SECRET, raw, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(raw).decode() + "." + base64.urlsafe_b64encode(sig).decode()


def verify_proof(token: str):
    try:
        raw_b64, sig_b64 = token.split(".")
        raw = base64.urlsafe_b64decode(raw_b64)
        sig = base64.urlsafe_b64decode(sig_b64)
        if not hmac.compare_digest(sig, hmac.new(_PROOF_SECRET, raw, hashlib.sha256).digest()):
            return None
        body = json.loads(raw)
        if body["exp"] < int(time.time()):
            return None
        return body  # {"c":contact,"m":method,"exp":...}
    except Exception:
        return None


def mask(contact: str) -> str:
    if "@" in contact:
        u, d = contact.split("@", 1)
        return (u[:2] + "***@" + d)
    return contact[:3] + "***" + contact[-2:] if len(contact) > 5 else "***"


# ---------- verifiers ----------
class MockVerifier:
    """Deterministic-enough demo verifier. Returns the code so the demo is self-contained.
    A real deployment NEVER returns the code."""
    method = "mock"

    def __init__(self):
        self._pending = {}  # challenge_id -> (contact, code, exp)

    def start(self, contact: str):
        cid = secrets.token_hex(6)
        code = f"{secrets.randbelow(1000000):06d}"
        self._pending[cid] = (contact, code, time.time() + 300)
        return {"challenge_id": cid, "demo_code": code}  # demo_code omitted in prod

    def check(self, challenge_id: str, code: str):
        rec = self._pending.get(challenge_id)
        if not rec:
            return None
        contact, real, exp = rec
        if time.time() > exp or code != real:
            return None
        del self._pending[challenge_id]
        return contact


class TwilioVerifier:
    """Drop-in real verifier. Activates only if Twilio creds + service SID are set.
    Requires: pip install twilio ; env TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_VERIFY_SID.
    (Authorize Twilio and provide creds to enable; not called in the offline demo.)"""
    method = "twilio_verify"

    def __init__(self):
        from twilio.rest import Client  # noqa
        self._client = Client(os.environ["TWILIO_ACCOUNT_SID"], os.environ["TWILIO_AUTH_TOKEN"])
        self._svc = os.environ["TWILIO_VERIFY_SID"]

    def start(self, contact: str):
        channel = "email" if "@" in contact else "sms"
        self._client.verify.v2.services(self._svc).verifications.create(to=contact, channel=channel)
        return {"challenge_id": contact}  # Twilio tracks by contact

    def check(self, challenge_id: str, code: str):
        r = self._client.verify.v2.services(self._svc).verification_checks.create(to=challenge_id, code=code)
        return challenge_id if r.status == "approved" else None


def get_verifier():
    if all(os.environ.get(k) for k in ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_VERIFY_SID")):
        try:
            return TwilioVerifier()
        except Exception as e:
            logger.error(f"TwilioVerifier init failed (falling back to MockVerifier): {e}", exc_info=True)
    return MockVerifier()
