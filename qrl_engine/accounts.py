"""
Issuer Account management for QRL's billing system.

This is the piece that didn't exist before: a persistent account that owns
credentials over time and holds a subscription status -- separate from the
one-off, anonymous-except-KYC issuance flow that already works for the free
tier.

Business model this supports (decided 2026-08-27, see
QRL_Migration_Runbook.md Section 12):
  - Free tier ("verify" usage mode / identification credentials): NO account
    needed at all. Untouched by anything in this module.
  - Paid membership ("authorize" usage mode / access-control credentials --
    events, venues, tickets, coupons): REQUIRES an active IssuerAccount with
    an active subscription. When the subscription lapses, every
    authorize-mode credential owned by that account gets suspended
    automatically; when it's reactivated, they're automatically reinstated.
    See Registry.suspend_all_for_account()/reinstate_all_for_account() in
    registry.py, which this module's caller (app.py, once the Stripe
    webhook handler is built) is expected to call in response to
    subscription lifecycle events.

Honest scope for this file specifically: account CRUD + subscription status
storage only. Stripe integration itself (Checkout session creation, webhook
signature verification, translating Stripe events into calls to this
module) is a separate, later piece of work -- not yet built.

Storage follows the exact same pattern as registry.py: Supabase when
configured, local AES-256-GCM-encrypted JSON otherwise, so this module has
zero new external dependencies and is fully testable without a live
Supabase project.
"""
from __future__ import annotations

import time
import uuid
from typing import Optional

from . import supabase_store
from . import security

# Matches the statuses a Stripe subscription can realistically be in, kept
# deliberately small: this module doesn't need Stripe's full status
# vocabulary (trialing, incomplete, etc.) until the Stripe integration
# phase actually needs to distinguish them.
STATUS_NONE = "none"        # account exists but has never subscribed
STATUS_ACTIVE = "active"    # subscription currently paid and active
STATUS_LAPSED = "lapsed"    # subscription was active, now isn't


class AccountRegistry:
    def __init__(self, store_path: str = "accounts.json", key_path: str = "accounts.json.key"):
        self.store_path = store_path
        self.key_path = key_path
        self._use_supabase = supabase_store.is_configured()
        self._store = self._load_store()

    # ---------------- storage plumbing (mirrors registry.py's pattern) ----------------

    def _load_store(self) -> dict:
        if self._use_supabase:
            rows = supabase_store.select_all("accounts")
            return {row["account_id"]: self._row_to_account(row) for row in rows}
        return security.load_encrypted_json(self.store_path, self.key_path, default={})

    def _persist_account(self, account_id: str) -> None:
        if self._use_supabase:
            supabase_store.upsert("accounts", self._account_to_row(account_id, self._store[account_id]),
                                   on_conflict="account_id")
        else:
            security.save_encrypted_json(self.store_path, self.key_path, self._store)

    @staticmethod
    def _row_to_account(row: dict) -> dict:
        return {
            "account_id": row["account_id"], "contact": row["contact"],
            "created": row["created"],
            "subscription_status": row.get("subscription_status", STATUS_NONE),
            "stripe_customer_id": row.get("stripe_customer_id"),
            "stripe_subscription_id": row.get("stripe_subscription_id"),
            "events": row.get("events") or [],
        }

    @staticmethod
    def _account_to_row(account_id: str, account: dict) -> dict:
        return {
            "account_id": account_id, "contact": account["contact"],
            "created": account["created"],
            "subscription_status": account.get("subscription_status", STATUS_NONE),
            "stripe_customer_id": account.get("stripe_customer_id"),
            "stripe_subscription_id": account.get("stripe_subscription_id"),
            "events": account.get("events") or [],
        }

    # ---------------- account lifecycle ----------------

    def create_account(self, contact: str) -> str:
        """Creates a new IssuerAccount tied to a contact (email/phone --
        typically the same one used for KYC, but this module doesn't
        enforce that; app.py decides how the two connect). Returns the new
        account_id. Does NOT check for an existing account with the same
        contact -- call find_account_by_contact() first if you want
        one-account-per-contact behavior."""
        account_id = uuid.uuid4().hex[:12]
        self._store[account_id] = {
            "account_id": account_id, "contact": contact,
            "created": int(time.time()),
            "subscription_status": STATUS_NONE,
            "stripe_customer_id": None,
            "stripe_subscription_id": None,
            "events": [{"t": int(time.time()), "e": "created"}],
        }
        self._persist_account(account_id)
        return account_id

    def get_account(self, account_id: str) -> Optional[dict]:
        return self._store.get(account_id)

    def find_account_by_contact(self, contact: str) -> Optional[str]:
        """Returns the account_id of the first account matching this
        contact, or None. Used to avoid creating duplicate accounts for the
        same person across multiple issuance attempts."""
        for account_id, account in self._store.items():
            if account.get("contact") == contact:
                return account_id
        return None

    def is_subscription_active(self, account_id: str) -> bool:
        account = self._store.get(account_id)
        if account is None:
            return False
        return account.get("subscription_status") == STATUS_ACTIVE

    def set_subscription_status(self, account_id: str, status: str,
                                 stripe_customer_id: Optional[str] = None,
                                 stripe_subscription_id: Optional[str] = None) -> bool:
        """Updates an account's subscription status. Intended to be called
        by the (not-yet-built) Stripe webhook handler in response to
        subscription lifecycle events. Returns False if the account doesn't
        exist, True otherwise. Deliberately permissive about status
        transitions (doesn't enforce e.g. "can't go from none to lapsed")
        since Stripe's real event ordering can be non-obvious; the caller
        (webhook handler) is responsible for deciding when to also trigger
        Registry.suspend_all_for_account()/reinstate_all_for_account()."""
        account = self._store.get(account_id)
        if account is None:
            return False
        if status not in (STATUS_NONE, STATUS_ACTIVE, STATUS_LAPSED):
            raise ValueError(f"unknown subscription status: {status!r}")
        account["subscription_status"] = status
        if stripe_customer_id is not None:
            account["stripe_customer_id"] = stripe_customer_id
        if stripe_subscription_id is not None:
            account["stripe_subscription_id"] = stripe_subscription_id
        account["events"].append({"t": int(time.time()), "e": f"subscription_{status}"})
        self._persist_account(account_id)
        return True
