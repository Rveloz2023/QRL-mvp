"""
Dynamic Authorization State layer for QRL.

Implements the "Immutable Visual Credential with Dynamic Authenticated
Authorization State" concept: the physical/digital QRL credential never
changes, but every scan produces a fresh, signed STATE RESPONSE describing
what is currently true about it. The color is a rendering of that signed
decision -- never the security check itself. See
QRL_Patent_Mechanism_Specification_v1.docx, Section 4 (components) and
Section 6 (claim families F, K, L, M) for the design this implements.

Honest scope for this first pass:
  - Implemented: classify() maps every existing VerifyResult reason/status
    combination onto one of 7 state codes (claim family F).
  - Implemented: the state response is a separately signed payload (claim
    family L) -- credential_id + state + color + label + timestamp + nonce,
    signed with the SAME Ed25519 key that signs registry records, but as
    its own object, verifiable independent of the record signature.
  - Implemented: build_identified_state() for the two-stage color-handshake
    (claim family K) -- a "credential detected" (blue) pre-authorization
    signal, distinct from the final classified state.
  - NOT yet implemented: role-conditioned information disclosure (claim
    family M) -- every caller currently gets the same state response
    regardless of authenticated role. That's a distinct, larger change
    (requires a role/identity concept for the SCANNING party, not just the
    credential) and is intentionally deferred to a later pass rather than
    bolted on here.
  - NOT yet implemented: PENDING status has no registry-side trigger yet
    (no code path currently sets a credential to "pending" -- only
    active/suspended/revoked exist). The state code and color are defined
    and tested so the mapping is ready the day a pending-setting code path
    exists, but nothing produces that status today.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, asdict
from typing import Optional
import secrets

from .registry import VerifyResult, Registry


# ---------------------------------------------------------------------------
# State code table
#
# Each entry: (state_code, color_name, color_hex, label). color_hex is what
# the scan page actually renders; color_name is the stable machine-readable
# identifier a third-party scanner app would key off of (never rely on
# color_hex alone -- hex values are a presentation detail that could change,
# color_name + state_code are the stable contract).
# ---------------------------------------------------------------------------

AUTHORIZED = "AUTHORIZED"
VERIFIED = "VERIFIED"
PENDING = "PENDING"
ADDITIONAL_VERIFICATION_REQUIRED = "ADDITIONAL_VERIFICATION_REQUIRED"
REVOKED = "REVOKED"
SUSPENDED = "SUSPENDED"
SECURITY_EVENT = "SECURITY_EVENT"

_STATE_TABLE = {
    AUTHORIZED: ("green", "#0a7d33", "Authorized"),
    VERIFIED: ("blue", "#0b57d0", "Verified \u2014 awaiting authorization"),
    PENDING: ("yellow", "#c79100", "Pending"),
    ADDITIONAL_VERIFICATION_REQUIRED: ("orange", "#c2560a", "Additional verification required"),
    REVOKED: ("red", "#b00020", "Revoked"),
    SUSPENDED: ("purple", "#6a1b9a", "Suspended \u2014 under review"),
    SECURITY_EVENT: ("black", "#1a1a1a", "Unable to validate"),
}


@dataclass
class ClassifiedState:
    state: str
    color_name: str
    color_hex: str
    label: str


def classify(v: VerifyResult) -> ClassifiedState:
    """Map a VerifyResult (from Registry.verify/authorize/authenticate_check)
    onto one of the 7 state codes. Exhaustive: every branch is named
    explicitly, and anything genuinely unrecognized falls through to
    SECURITY_EVENT rather than silently defaulting to a permissive state --
    an unmapped reason is a bug to fix, not something to render as
    AUTHORIZED."""
    reason = (v.reason or "").strip()
    status = (v.status or "").strip()

    if status == "revoked" or reason == "revoked":
        code = REVOKED
    elif status == "suspended" or reason == "suspended":
        code = SUSPENDED
    elif reason in ("unknown", "bad_signature"):
        code = SECURITY_EVENT
    elif reason == "replayed_challenge":
        # A replay attempt against a real challenge protocol is a genuine
        # anomaly signal, not a routine retry -- distinct from an expired
        # or garbled token below.
        code = SECURITY_EVENT
    elif reason in ("verified", "authorized", "authenticated"):
        code = AUTHORIZED
    elif reason in ("mode_not_declared", "action_not_authorized",
                     "invalid_challenge", "expired_challenge"):
        code = ADDITIONAL_VERIFICATION_REQUIRED
    else:
        # Unrecognized reason: fail closed, not open.
        code = SECURITY_EVENT

    color_name, color_hex, label = _STATE_TABLE[code]
    return ClassifiedState(state=code, color_name=color_name, color_hex=color_hex, label=label)


def _state_payload(code_id: str, classified: ClassifiedState) -> dict:
    return {
        "credential_id": code_id,
        "state": classified.state,
        "color": classified.color_name,
        "label": classified.label,
        "timestamp": int(time.time()),
        "nonce": secrets.token_hex(8),
    }


def build_signed_state(registry: Registry, code_id: str, v: Optional[VerifyResult] = None) -> dict:
    """Main entry point: classify the credential's current verify() result
    and return a signed state-response dict ready to hand to a template or
    a JSON API. If `v` isn't supplied, calls registry.verify(code_id)
    itself (the common case for the public resolver page)."""
    if v is None:
        v = registry.verify(code_id)
    classified = classify(v)
    payload = _state_payload(code_id, classified)
    payload["signature"] = registry.sign_payload(payload)
    return payload


def build_identified_state(registry: Registry, code_id: str) -> Optional[dict]:
    """Two-stage color-handshake, stage 1 (claim family K): a 'credential
    detected, not yet authorized' signal -- BLUE -- for credentials that
    declare 'authenticate' as a usage mode. Returns None if the credential
    doesn't exist, isn't active, or doesn't declare 'authenticate' (in
    which case there is no meaningful pre-authorization stage to show;
    callers should fall back to build_signed_state's final classification
    directly)."""
    record = registry._store.get(code_id)
    if record is None or record.get("status") != "active":
        return None
    if "authenticate" not in (record.get("usage_modes") or []):
        return None
    color_name, color_hex, label = _STATE_TABLE[VERIFIED]
    classified = ClassifiedState(state=VERIFIED, color_name=color_name, color_hex=color_hex, label=label)
    payload = _state_payload(code_id, classified)
    payload["signature"] = registry.sign_payload(payload)
    return payload


def verify_state_signature(registry: Registry, payload: dict) -> bool:
    """Independently verify a state response's signature -- what a
    third-party scanner app would call before trusting/rendering a state
    response it received over the wire, distinct from trusting the
    transport layer alone."""
    body = {k: v for k, v in payload.items() if k != "signature"}
    sig = payload.get("signature", "")
    return registry.verify_payload(body, sig)
