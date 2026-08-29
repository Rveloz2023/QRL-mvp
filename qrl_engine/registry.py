"""
QRL issuing registry — Phase 1 MVP.
Signed governing records (Ed25519), three usage verbs, real-time revocation.
Local JSON store for the MVP; swap for Postgres/Supabase behind the same interface.

The three usage verbs (authenticate / authorize / verify) are three
DISTINCT protocols, each answering a different question and using a
different mechanism -- not one check wearing three labels:

  - verify(code_id): "is this a genuine, currently-active credential?" A
    single stateless read (signature + status). This is what the public
    resolver page (/c/<code_id>) shows anyone who scans the code.

  - authorize(code_id, action): "is this credential currently permitted to
    do <action>?" Same base validity check as verify, PLUS a scope check
    against the record's signed authorized_actions list. A credential not
    declared for authorize use, or not scoped for the requested action,
    is denied even if it's perfectly valid otherwise.

  - authenticate(code_id): "does whoever is asking actually possess the
    real code right now, not just its code_id?" A two-step challenge-
    response protocol (authenticate_start / authenticate_check) using a
    short-lived, single-use, HMAC-signed nonce -- structurally different
    from the other two, which are single-call reads. Defeats a stale or
    guessed code_id being used to impersonate a real scan.
"""
from __future__ import annotations
import base64, hashlib, hmac, json, os, secrets, time, uuid
from dataclasses import dataclass
from typing import Optional
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from . import security
from . import supabase_store
from . import challenge_store

RESOLVER_BASE = "https://res.qrl.example/c/"

# Separate secret from kyc.py's registrant-verification proofs on purpose --
# distinct protocols should not share cryptographic material, so a leak or
# rotation of one can't be replayed against the other.
_AUTHN_SECRET = os.environ.get("QRL_AUTHN_SECRET", "dev-authn-secret-change-me").encode()
_AUTHN_CHALLENGE_TTL = int(os.environ.get("QRL_AUTHN_CHALLENGE_TTL", "90"))  # seconds


@dataclass
class VerifyResult:
    ok: bool
    reason: str
    entity: Optional[str] = None
    destination: Optional[str] = None
    usage_modes: Optional[list] = None
    assurance: Optional[str] = None
    status: Optional[str] = None


def _canonical(record: dict) -> bytes:
    payload = {k: v for k, v in record.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


class Registry:
    def __init__(self, store_path: str = "registry.json", key_path: str = "issuer_key.pem",
                 challenges: Optional[object] = None):
        self.store_path = store_path
        self.key_path = key_path
        self._key = self._load_or_create_key()
        self._pub = self._key.public_key()
        # Current signing pubkey + any RETIRED pubkeys, so records signed
        # before a key rotation still verify. Signing always uses the current
        # key; verification tries current first, then retired (verify-only).
        self._verify_keys = self._load_verify_keys()
        self._use_supabase = supabase_store.is_configured()
        self._store = self._load_store()
        # single-use tracking for the authenticate challenge-response
        # protocol; see challenge_store.py for the memory-vs-Redis tradeoff
        # (same shape as app.py's RATELIMIT_STORAGE_URI decision).
        self._challenges = challenges if challenges is not None else challenge_store.get_store()

    def _load_or_create_key(self) -> Ed25519PrivateKey:
        """Loads the issuer's Ed25519 signing key. Prefers QRL_ISSUER_PRIVATE_KEY
        (base64-encoded PKCS8 PEM bytes) for stateless/multi-instance hosts
        (Cloud Run, any autoscaled container platform) where local disk is
        NOT guaranteed to persist across restarts or be shared across
        instances -- without this env var, each new instance would silently
        generate its OWN random key, and credentials signed by one instance
        would fail to verify on another. Falls back to the local key file
        for single-instance/local-dev use (e.g. `make run`, Render's single
        free-tier instance)."""
        env_key = os.environ.get("QRL_ISSUER_PRIVATE_KEY", "").strip()
        if env_key:
            pem_bytes = base64.b64decode(env_key)
            key = serialization.load_pem_private_key(pem_bytes, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError(
                    "QRL_ISSUER_PRIVATE_KEY must decode to an Ed25519 private key in "
                    "PKCS8 PEM format, base64-encoded. Generate one with: "
                    "python -c \"from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; "
                    "from cryptography.hazmat.primitives import serialization; import base64; "
                    "k=Ed25519PrivateKey.generate(); "
                    "print(base64.b64encode(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())).decode())\""
                )
            return key

        if os.path.exists(self.key_path):
            with open(self.key_path, "rb") as f:
                return serialization.load_pem_private_key(f.read(), password=None)
        key = Ed25519PrivateKey.generate()
        with open(self.key_path, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        return key

    @staticmethod
    def _pub_raw(pub) -> bytes:
        return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def issuer_pubkey_hex(self) -> str:
        """Hex of the current signing public key (32-byte Ed25519 raw). Publish
        this and add it to QRL_RETIRED_PUBKEYS before rotating to a new key so
        already-issued credentials keep verifying."""
        return self._pub_raw(self._pub).hex()

    def _load_verify_keys(self):
        """Return [current_pubkey] + retired verify-only pubkeys. Retired keys
        come from the QRL_RETIRED_PUBKEYS env var (comma-separated 64-char hex
        of raw Ed25519 public keys) and/or *.pub / *.pem files in a
        'retired_keys/' directory beside the primary key. Duplicates and
        unparseable entries are ignored; retired keys can never sign."""
        keys = [self._pub]
        seen = {self._pub_raw(self._pub)}

        def _add(pk):
            raw = self._pub_raw(pk)
            if raw not in seen:
                keys.append(pk); seen.add(raw)

        for h in os.environ.get("QRL_RETIRED_PUBKEYS", "").replace(" ", "").split(","):
            if not h:
                continue
            try:
                _add(Ed25519PublicKey.from_public_bytes(bytes.fromhex(h)))
            except Exception:
                pass

        rdir = os.path.join(os.path.dirname(os.path.abspath(self.key_path)) or ".", "retired_keys")
        if os.path.isdir(rdir):
            for fn in sorted(os.listdir(rdir)):
                if not fn.endswith((".pub", ".pem")):
                    continue
                try:
                    data = open(os.path.join(rdir, fn), "rb").read()
                    try:
                        _add(serialization.load_pem_public_key(data))
                    except Exception:
                        _add(Ed25519PublicKey.from_public_bytes(bytes.fromhex(data.decode().strip())))
                except Exception:
                    pass
        return keys

    def _load_store(self) -> dict:
        if self._use_supabase:
            rows = supabase_store.select_all("credentials")
            return {row["code_id"]: self._row_to_record(row) for row in rows}
        # Local encrypted-JSON stop-gap (Fernet), used when SUPABASE_URL/KEY
        # aren't set. Transparently reads legacy plaintext files too.
        # See qrl_engine/security.py.
        return security.load_encrypted_json(self.store_path, self.store_path + ".key", {})

    def _save_store(self) -> None:
        """Full-store rewrite -- only used by the local-JSON path. The
        Supabase path never calls this; it upserts a single changed record
        via _persist_record() instead (see issue()/revoke())."""
        security.save_encrypted_json(self.store_path, self.store_path + ".key", self._store)

    def _persist_record(self, code_id: str) -> None:
        """Write the single changed record to whichever backend is active."""
        if self._use_supabase:
            supabase_store.upsert("credentials", self._record_to_row(code_id, self._store[code_id]),
                                   on_conflict="code_id")
        else:
            self._save_store()

    @staticmethod
    def _row_to_record(row: dict) -> dict:
        """Supabase row -> the same in-memory record shape the rest of the
        code (and app.py's dashboard, which reads reg._store directly)
        already expects.

        NOTE on `authorized_actions` (added for the authorize protocol),
        `marketing_consent`/`marketing_consent_at` (added for the optional
        promotional-contact opt-in), and `owner_account_id` (added for the
        billing system -- links an authorize-mode credential to the
        IssuerAccount that must have an active subscription for it to
        exist): this READ path is safe against an un-migrated Supabase
        project -- .get(..., default) means old rows just come back with
        the field's safe default instead of raising. The WRITE path is NOT
        automatically safe: _record_to_row() below always includes these
        keys, and PostgREST rejects an upsert/insert payload that names a
        column the table doesn't have. So issuing or revoking ANY
        credential against a live Supabase project will start failing the
        moment this code ships, unless these columns have already been
        added first. Run this migration before deploying:
            ALTER TABLE credentials
              ADD COLUMN IF NOT EXISTS authorized_actions jsonb DEFAULT '[]'::jsonb;
            ALTER TABLE credentials
              ADD COLUMN IF NOT EXISTS marketing_consent boolean DEFAULT false;
            ALTER TABLE credentials
              ADD COLUMN IF NOT EXISTS marketing_consent_at bigint DEFAULT NULL;
            ALTER TABLE credentials
              ADD COLUMN IF NOT EXISTS owner_account_id text DEFAULT NULL;
        (Not applied from this build environment -- Supabase's REST API is
        outside this sandbox's network allowlist, same limitation noted
        elsewhere in this repo. Confirmed only against the local-JSON path
        and the protocol-compatible mock server in
        tests/test_supabase_store.py, not the live project.)"""
        return {
            "id": row["code_id"], "entity": row["entity"], "destination": row["destination"],
            "usage_modes": row["usage_modes"], "assurance": row["assurance"],
            "verified": row.get("verified"), "options": row.get("options") or [],
            "authorized_actions": row.get("authorized_actions") or [],
            "marketing_consent": row.get("marketing_consent") or False,
            "marketing_consent_at": row.get("marketing_consent_at"),
            "owner_account_id": row.get("owner_account_id"),
            "status": row["status"], "created": row["created"],
            "events": row["events"], "signature": row["signature"],
        }

    @staticmethod
    def _record_to_row(code_id: str, record: dict) -> dict:
        return {
            "code_id": code_id, "entity": record["entity"], "destination": record["destination"],
            "usage_modes": record["usage_modes"], "assurance": record["assurance"],
            "verified": record.get("verified"), "options": record.get("options") or [],
            "authorized_actions": record.get("authorized_actions") or [],
            "marketing_consent": record.get("marketing_consent") or False,
            "marketing_consent_at": record.get("marketing_consent_at"),
            "owner_account_id": record.get("owner_account_id"),
            "status": record["status"], "created": record["created"],
            "events": record["events"], "signature": record["signature"],
        }

    def _sign(self, record: dict) -> str:
        return self._key.sign(_canonical(record)).hex()

    def _signature_valid(self, record: dict) -> bool:
        try:
            sig = bytes.fromhex(record["signature"])
        except Exception:
            return False
        msg = _canonical(record)
        # Accept a signature from the current key OR any retired key (rotation).
        for pk in self._verify_keys:
            try:
                pk.verify(sig, msg)
                return True
            except Exception:
                continue
        return False

    def issue(self, entity: str, destination: str, usage_modes: Optional[list] = None,
              assurance: str = "Authentic", verified: Optional[dict] = None, options: Optional[list] = None,
              authorized_actions: Optional[list] = None, marketing_consent: bool = False,
              owner_account_id: Optional[str] = None) -> tuple[str, str, dict]:
        code_id = uuid.uuid4().hex[:12]
        record = {
            "id": code_id, "entity": entity, "destination": destination,
            "usage_modes": usage_modes or ["verify"], "assurance": assurance,
            "verified": verified or None,
            "options": options or [],
            # scope for the authorize() protocol -- only meaningful (and
            # only checked) when "authorize" is in usage_modes.
            "authorized_actions": authorized_actions or [],
            # SEPARATE, optional opt-in for promotional contact -- deliberately
            # independent of credential validity/status (mirrors the payment/
            # subscription separation decided earlier: a marketing preference
            # must never gate or affect whether a credential verifies/
            # authorizes/authenticates). Only True when the person explicitly
            # checked the (unchecked-by-default) marketing consent box; the
            # timestamp exists so there's a real, defensible record of WHEN
            # consent was given, not just that it was. A future marketing
            # agent reads this field; nothing in this codebase acts on it.
            "marketing_consent": bool(marketing_consent),
            "marketing_consent_at": int(time.time()) if marketing_consent else None,
            # Billing system (see accounts.py + QRL_Migration_Runbook.md
            # Section 12): None for free-tier "verify" credentials -- those
            # are never touched by billing, by design. Only set (and only
            # meaningful) for "authorize"-mode (access-control) credentials,
            # which require an owning IssuerAccount with an active
            # subscription. app.py's issuance route is responsible for
            # actually enforcing that requirement before calling issue();
            # this field is just the link, not the enforcement.
            "owner_account_id": owner_account_id,
            "status": "active", "created": int(time.time()),
            "events": [{"t": int(time.time()), "e": "issued"}],
        }
        record["signature"] = self._sign(record)
        self._store[code_id] = record
        self._persist_record(code_id)
        return code_id, RESOLVER_BASE + code_id, record

    def _base_check(self, code_id: str) -> tuple[Optional[dict], Optional[VerifyResult]]:
        """Shared first stage for all three protocols: does the record
        exist, is the signature intact, is the credential currently
        active? Returns (record, None) on success, or (None, VerifyResult)
        with the failure already populated. Each protocol layers its own
        additional check on top of this."""
        record = self._store.get(code_id)
        if record is None:
            return None, VerifyResult(False, "unknown")
        if not self._signature_valid(record):
            return None, VerifyResult(False, "bad_signature")
        if record["status"] != "active":
            return None, VerifyResult(False, record["status"], entity=record["entity"], status=record["status"])
        return record, None

    def verify(self, code_id: str) -> VerifyResult:
        """Protocol 1/3 -- VERIFY: "is this a genuine, currently-active
        credential?" A single stateless read. This is what the public
        resolver page shows anyone who scans the code; it deliberately
        does NOT gate on usage_modes -- every issued credential is
        verifiable by design, regardless of which other protocols it also
        supports."""
        record, failure = self._base_check(code_id)
        if failure:
            return failure
        return VerifyResult(True, "verified", entity=record["entity"],
                            destination=record["destination"], usage_modes=record["usage_modes"],
                            assurance=record["assurance"], status=record["status"])

    def authorize(self, code_id: str, action: str) -> VerifyResult:
        """Protocol 2/3 -- AUTHORIZE: "is this credential currently
        permitted to do <action>?" Same base validity check as verify(),
        PLUS: the credential must have declared "authorize" as a usage
        mode, AND the requested action must be in its signed
        authorized_actions scope. Denies by default -- a valid, active,
        genuine credential with no matching scope is still denied. This is
        the authoriZation layer: distinct from "is it real" (verify) and
        "does the caller possess it" (authenticate)."""
        record, failure = self._base_check(code_id)
        if failure:
            return failure
        if "authorize" not in (record.get("usage_modes") or []):
            return VerifyResult(False, "mode_not_declared", entity=record["entity"], status=record["status"])
        if action not in (record.get("authorized_actions") or []):
            return VerifyResult(False, "action_not_authorized", entity=record["entity"], status=record["status"])
        return VerifyResult(True, "authorized", entity=record["entity"],
                            destination=record["destination"], usage_modes=record["usage_modes"],
                            assurance=record["assurance"], status=record["status"])

    # ---------------- authenticate: challenge-response / proof-of-possession ----------------
    #
    # Two calls, not one -- this is the structural difference from verify()
    # and authorize(), which are both single-call reads. authenticate_start
    # issues a short-lived, single-use, HMAC-signed token bound to this
    # code_id; authenticate_check only succeeds if that exact token comes
    # back, unexpired and not already spent. A static/cached/guessed
    # code_id alone can never pass authenticate -- only a caller who
    # completed a fresh round trip against the real credential within the
    # TTL window can.
    #
    # Honest scope: this proves "a live round trip against this code_id
    # happened just now, exactly once" -- it does NOT prove the token was
    # physically scanned off the printed/displayed code itself (that would
    # need the challenge embedded in the code's payload or a companion
    # device-binding channel, both future work). It's a real, distinct
    # protocol with a real anti-replay guarantee; it is not yet full
    # physical-possession proof.

    def _challenge_token(self, code_id: str, nonce: str, exp: int) -> str:
        body = {"code_id": code_id, "nonce": nonce, "exp": exp}
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        sig = hmac.new(_AUTHN_SECRET, raw, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(raw).decode() + "." + base64.urlsafe_b64encode(sig).decode()

    def _parse_challenge_token(self, token: str) -> Optional[dict]:
        try:
            raw_b64, sig_b64 = token.split(".")
            raw = base64.urlsafe_b64decode(raw_b64)
            sig = base64.urlsafe_b64decode(sig_b64)
            if not hmac.compare_digest(sig, hmac.new(_AUTHN_SECRET, raw, hashlib.sha256).digest()):
                return None
            return json.loads(raw)
        except Exception:
            return None

    def authenticate_start(self, code_id: str) -> Optional[dict]:
        """Step 1: issue a challenge. Returns None for an unknown code_id
        or one that doesn't declare "authenticate" as a usage mode (no
        state is created server-side either way -- the token is
        self-contained, so "issuing" one costs nothing to skip)."""
        record = self._store.get(code_id)
        if record is None or "authenticate" not in (record.get("usage_modes") or []):
            return None
        nonce = secrets.token_hex(16)
        exp = int(time.time()) + _AUTHN_CHALLENGE_TTL
        token = self._challenge_token(code_id, nonce, exp)
        return {"challenge_id": token, "code_id": code_id, "expires_in": _AUTHN_CHALLENGE_TTL}

    def authenticate_check(self, code_id: str, challenge_id: str) -> VerifyResult:
        """Step 2: redeem the challenge. Validates signature, code_id
        binding, expiry, and single-use -- in that order -- before falling
        through to the same base credential check verify()/authorize()
        use."""
        body = self._parse_challenge_token(challenge_id)
        if body is None:
            return VerifyResult(False, "invalid_challenge")
        if body.get("code_id") != code_id:
            return VerifyResult(False, "invalid_challenge")
        if int(body.get("exp", 0)) < int(time.time()):
            return VerifyResult(False, "expired_challenge")
        # Claim must happen AFTER validity checks (no point burning the
        # single use on a token that was never going to succeed anyway)
        # but BEFORE the base credential check, so two racing redemption
        # attempts can't both ride the same valid-at-the-time record.
        if not self._challenges.claim(challenge_id, _AUTHN_CHALLENGE_TTL):
            return VerifyResult(False, "replayed_challenge")
        record, failure = self._base_check(code_id)
        if failure:
            return failure
        if "authenticate" not in (record.get("usage_modes") or []):
            return VerifyResult(False, "mode_not_declared", entity=record["entity"], status=record["status"])
        return VerifyResult(True, "authenticated", entity=record["entity"],
                            destination=record["destination"], usage_modes=record["usage_modes"],
                            assurance=record["assurance"], status=record["status"])

    def revoke(self, code_id: str, reason: str = "revoked") -> bool:
        record = self._store.get(code_id)
        if record is None:
            return False
        record["status"] = "revoked"
        record["events"].append({"t": int(time.time()), "e": "revoked", "reason": reason})
        record["signature"] = self._sign(record)
        self._persist_record(code_id)
        return True

    def suspend(self, code_id: str, reason: str = "suspended") -> bool:
        """Reversible hold, distinct from revoke(): intended for anomaly
        review / manual hold, not permanent withdrawal. Only moves an
        ACTIVE credential to suspended -- a revoked credential cannot be
        suspended (revocation is final; use reinstate() only from
        suspended, never from revoked)."""
        record = self._store.get(code_id)
        if record is None or record["status"] != "active":
            return False
        record["status"] = "suspended"
        record["events"].append({"t": int(time.time()), "e": "suspended", "reason": reason})
        record["signature"] = self._sign(record)
        self._persist_record(code_id)
        return True

    def reinstate(self, code_id: str, reason: str = "reinstated") -> bool:
        """Returns a SUSPENDED credential to active. Deliberately does NOT
        accept a revoked credential -- revocation has no reinstate path in
        this MVP, matching the "revocation is final" model used elsewhere
        (registry.py module docstring / hostile_report.md)."""
        record = self._store.get(code_id)
        if record is None or record["status"] != "suspended":
            return False
        record["status"] = "active"
        record["events"].append({"t": int(time.time()), "e": "reinstated", "reason": reason})
        record["signature"] = self._sign(record)
        self._persist_record(code_id)
        return True

    def suspend_all_for_account(self, account_id: str, reason: str = "membership_lapsed") -> list:
        """Billing system cascading suspend (see accounts.py and
        QRL_Migration_Runbook.md Section 12): when an IssuerAccount's
        subscription lapses, every ACTIVE authorize-mode (access-control)
        credential it owns gets suspended -- like a gym keycard being
        deactivated when membership lapses. Deliberately scoped to
        "authorize" in usage_modes only: a free-tier "verify" credential
        should never have owner_account_id set in the first place (nothing
        in this codebase requires an account for free issuance), but this
        extra check makes the free-tier/billing separation explicit and
        enforced here too, not just assumed from upstream discipline.
        Returns the list of code_ids actually suspended (already-suspended
        or already-revoked credentials are left alone, not double-counted)."""
        suspended = []
        for code_id, record in self._store.items():
            if (record.get("owner_account_id") == account_id
                    and "authorize" in record.get("usage_modes", [])
                    and record["status"] == "active"):
                if self.suspend(code_id, reason=reason):
                    suspended.append(code_id)
        return suspended

    def reinstate_all_for_account(self, account_id: str, reason: str = "membership_reactivated") -> list:
        """Mirror of suspend_all_for_account(): when a lapsed subscription
        is reactivated, every SUSPENDED authorize-mode credential owned by
        that account is automatically reinstated (confirmed behavior,
        2026-08-27 -- "like reactivating a gym keycard"). Credentials that
        were REVOKED (not merely suspended) are never touched -- revocation
        remains final regardless of billing status, same as reinstate()'s
        existing rule."""
        reinstated = []
        for code_id, record in self._store.items():
            if (record.get("owner_account_id") == account_id
                    and "authorize" in record.get("usage_modes", [])
                    and record["status"] == "suspended"):
                if self.reinstate(code_id, reason=reason):
                    reinstated.append(code_id)
        return reinstated

    def resolve_url(self, code_id: str) -> str:
        return RESOLVER_BASE + code_id

    # ---------------- generic signed-payload helpers ----------------
    #
    # Used by qrl_engine/authorization_state.py to sign the DYNAMIC
    # authorization-state response (color/label/state code) with the same
    # Ed25519 key that signs registry records -- but as a SEPARATE signed
    # object, not a mutation of the record itself. This lets a state
    # response be transmitted/verified independently of the record (e.g.
    # to a third-party scanner app) while still tracing back to the same
    # issuer key and rotation history.

    def sign_payload(self, payload: dict) -> str:
        """Sign an arbitrary dict with the CURRENT signing key. Returns hex
        signature. Caller is responsible for canonicalizing/serializing
        `payload` the same way every time (see _canonical)."""
        return self._key.sign(_canonical(payload)).hex()

    def verify_payload(self, payload: dict, signature_hex: str) -> bool:
        """Verify an arbitrary dict's signature against the current key OR
        any retired key (so state responses signed before a key rotation
        still verify), mirroring _signature_valid()'s behavior for
        registry records."""
        try:
            sig = bytes.fromhex(signature_hex)
        except Exception:
            return False
        msg = _canonical(payload)
        for pk in self._verify_keys:
            try:
                pk.verify(sig, msg)
                return True
            except Exception:
                continue
        return False
