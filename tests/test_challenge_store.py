"""
Tests for qrl_engine/challenge_store.py -- the single-use nonce tracking
behind the authenticate protocol's replay protection.

Same honest-scope note as tests/test_rate_limit_redis.py: no real Redis
server in this environment, so the Redis path is verified via fakeredis
wired in-process through a real redis.ConnectionPool (not TcpFakeServer,
which doesn't reliably emulate what's needed here either -- see that file's
docstring for why). The Redis commands challenge_store.py actually uses
(SET ... NX EX) are simple, single-command operations with no Lua
scripting involved, so this is a more direct/simpler exercise than the
rate limiter's test, not a Lua workaround.

Run: PYTHONPATH=. python -m pytest tests/test_challenge_store.py -v
"""
from __future__ import annotations

import pytest
import redis

from qrl_engine.challenge_store import MemoryChallengeStore, RedisChallengeStore, get_store

fakeredis = pytest.importorskip("fakeredis")


def test_memory_store_claims_once(monkeypatch):
    store = MemoryChallengeStore()
    assert store.claim("token-a", 60) is True
    assert store.claim("token-a", 60) is False   # replay
    assert store.claim("token-b", 60) is True    # different token, unaffected


def test_memory_store_sweeps_expired_entries():
    """Not a strict behavioral requirement (an expired-but-unswept entry
    would just look like a still-claimed token, never a security gap in
    the wrong direction), but confirms an entry past its TTL actually gets
    removed on the next sweep rather than growing the dict unbounded
    forever in a long-running process."""
    import time
    store = MemoryChallengeStore()
    store.claim("short-lived", ttl_seconds=-1)  # already "expired" the instant it's claimed
    assert "short-lived" in store._seen
    store._sweep(time.time() + 10)  # sweep well past its expiry
    assert "short-lived" not in store._seen


def test_get_store_dispatches_on_uri_scheme():
    assert isinstance(get_store("memory://"), MemoryChallengeStore)
    assert isinstance(get_store(""), MemoryChallengeStore)


# ---------------------------------------------------------------------------
# Redis-backed path -- real claim-or-reject semantics, real shared state
# across two independently-constructed stores (the multi-worker scenario).
# ---------------------------------------------------------------------------

@pytest.fixture
def fake_redis_pool():
    return fakeredis.FakeServer()


def _redis_store_on(server) -> RedisChallengeStore:
    store = RedisChallengeStore.__new__(RedisChallengeStore)  # bypass from_url
    store._client = redis.Redis(connection_pool=redis.ConnectionPool(
        connection_class=fakeredis.FakeRedisConnection, server=server))
    store._prefix = "qrl:challenge:"
    return store


def test_redis_store_claims_once(fake_redis_pool):
    store = _redis_store_on(fake_redis_pool)
    assert store.claim("token-a", 60) is True
    assert store.claim("token-a", 60) is False


def test_redis_store_shares_claims_across_independent_instances(fake_redis_pool):
    """The actual multi-worker scenario this module exists for: two
    separate RedisChallengeStore objects (simulating two gunicorn workers)
    pointed at the same backend must agree on who claimed a token first."""
    worker_a = _redis_store_on(fake_redis_pool)
    worker_b = _redis_store_on(fake_redis_pool)

    assert worker_a.claim("shared-token", 60) is True
    # worker_b sees it as already claimed, even though it never claimed it
    # itself -- proves the state is actually shared, not per-instance.
    assert worker_b.claim("shared-token", 60) is False


def test_redis_store_does_not_share_with_a_different_backend(fake_redis_pool):
    """Sanity control: two stores on genuinely different backends must NOT
    share state, so the "shared" test above is demonstrating something
    real."""
    other_server = fakeredis.FakeServer()
    worker_a = _redis_store_on(fake_redis_pool)
    worker_c = _redis_store_on(other_server)

    assert worker_a.claim("same-token-name", 60) is True
    assert worker_c.claim("same-token-name", 60) is True  # independent backend, so also True
