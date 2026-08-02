"""
Single-use nonce tracking for the `authenticate` protocol's challenge-response
flow (see registry.py: authenticate_start / authenticate_check).

The authenticate challenge token itself is self-contained and stateless (an
HMAC-signed blob carrying its own code_id/nonce/expiry -- same pattern as
kyc.py's issue_proof/verify_proof), so issuing a challenge needs no shared
state at all and is multi-worker-safe by construction. But a signed,
not-yet-expired token is, by itself, replayable any number of times within
its TTL window -- proof of possession requires the response to be
consumable exactly once. That "have we seen this token before" check is the
one piece of state this module exists to hold.

Same honest pattern as app.py's RATELIMIT_STORAGE_URI: an in-memory store
works for a single process; a real multi-worker/multi-instance deployment
needs every worker checking the same store, or replay protection silently
degrades to "replayable once per worker" instead of "replayable never".
Set CHALLENGE_STORAGE_URI to a redis:// URL to share state; if unset, falls
back to in-memory (with a lazy expiry sweep so it doesn't grow unbounded in
a long-running single process).
"""
from __future__ import annotations

import os
import threading
import time


class MemoryChallengeStore:
    """In-memory single-use tracking. Only safe for a single process."""

    def __init__(self):
        self._seen: dict[str, float] = {}  # token_id -> expiry epoch
        self._lock = threading.Lock()

    def _sweep(self, now: float) -> None:
        expired = [k for k, exp in self._seen.items() if exp <= now]
        for k in expired:
            del self._seen[k]

    def claim(self, token_id: str, ttl_seconds: int) -> bool:
        """Returns True the first time a given token_id is claimed (i.e. the
        challenge-response may proceed), False on any subsequent attempt
        (replay -- reject)."""
        now = time.time()
        with self._lock:
            self._sweep(now)
            if token_id in self._seen:
                return False
            self._seen[token_id] = now + ttl_seconds
            return True


class RedisChallengeStore:
    """Shared single-use tracking via Redis SET ... NX EX -- atomic
    claim-if-absent-with-expiry in one round trip, so two workers racing on
    the same token_id can't both win."""

    def __init__(self, storage_uri: str, **redis_kwargs):
        import redis  # local import: only needed when actually configured
        self._client = redis.Redis.from_url(storage_uri, **redis_kwargs)
        self._prefix = "qrl:challenge:"

    def claim(self, token_id: str, ttl_seconds: int) -> bool:
        # SET key value NX EX ttl -- returns True only if the key didn't
        # already exist (this is the atomic "first claim wins" primitive;
        # a plain GET-then-SET would race between workers).
        return bool(self._client.set(self._prefix + token_id, "1", nx=True, ex=ttl_seconds))


def get_store(storage_uri: str | None = None, **redis_kwargs):
    """storage_uri defaults to the CHALLENGE_STORAGE_URI env var (falling
    back to memory://). Pass storage_uri explicitly (as the tests do) to
    avoid depending on process-wide env state."""
    uri = storage_uri if storage_uri is not None else os.environ.get("CHALLENGE_STORAGE_URI", "memory://")
    if uri.startswith("redis://") or uri.startswith("rediss://"):
        return RedisChallengeStore(uri, **redis_kwargs)
    return MemoryChallengeStore()
