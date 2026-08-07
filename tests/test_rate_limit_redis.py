"""
Tests for the Redis-backed rate-limit storage option added in app.py
(RATELIMIT_STORAGE_URI env var).

Honest scope: there is no real Redis server available in this environment
(no root/sudo to install one -- confirmed via `apt-get install redis-server`
failing with a permission error). So these tests run against `fakeredis`,
wired in-process via a real `redis.ConnectionPool(connection_class=
fakeredis.FakeRedisConnection, server=...)` -- the pattern fakeredis itself
documents for exactly this use case. This exercises the REAL `limits`/
flask-limiter code path end-to-end, including the Lua EVAL script
(`lua_incr_expire`) that `limits.storage.redis.RedisStorage.incr` requires
for every hit -- nothing about the rate-limit logic itself is mocked.
(An earlier version of this test tried fakeredis's `TcpFakeServer`, i.e.
going over a real TCP socket; that combination's Lua/EVALSHA emulation
crashed the fake server outright even with `lupa` installed. The
in-process connection-pool approach below sidesteps the broken transport
layer while still exercising the same storage/scripting code in `limits`.)

What this proves, for real: a `redis://` storage_uri actually gets used by
Limiter, and two independent Limiter instances pointed at the same backend
share rate-limit counters via the real moving-window Lua script (the
multi-worker scenario this feature exists for). What it does NOT prove:
behavior against a real production Redis server, or Redis-specific failure
modes (auth, TLS, cluster mode, eviction policy, network partitions). That
has to be confirmed against a real Redis instance in an actual deployment
-- consistent with how the Supabase integration in this repo is tested
against a protocol-compatible mock server rather than the live project
(see tests/test_supabase_store.py).

Run: PYTHONPATH=. python -m pytest tests/test_rate_limit_redis.py -v
"""
from __future__ import annotations

import importlib
import os

import pytest
import redis
from flask import Flask
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

fakeredis = pytest.importorskip("fakeredis")


@pytest.fixture
def fake_redis_pool():
    """A real redis.ConnectionPool backed by an in-process fakeredis
    server. Multiple pools built with the same `server=` object share the
    same in-memory keyspace -- this is what stands in for "two workers
    talking to the same Redis instance" below."""
    server = fakeredis.FakeServer()
    return server


def _pool_for(server) -> redis.ConnectionPool:
    return redis.ConnectionPool(connection_class=fakeredis.FakeRedisConnection, server=server)


# ---------------------------------------------------------------------------
# 1. Two independent Limiter instances sharing counters through the same
#    Redis-compatible backend -- the actual multi-worker scenario this
#    feature is for. This is the library-level mechanism, isolated from
#    app.py's own wiring (tested separately below).
# ---------------------------------------------------------------------------

def _make_limited_app(storage_uri: str, storage_options: dict, endpoint_fn) -> Flask:
    app = Flask(__name__)
    limiter = Limiter(get_remote_address, app=app, storage_uri=storage_uri,
                       storage_options=storage_options)
    # Same endpoint name ("ping") on both apps deliberately -- flask-limiter's
    # rate-limit key includes the Flask endpoint name, so two apps sharing a
    # backend but using different view-function names would (correctly) get
    # separate counters. Using the same name here simulates two *identical*
    # worker processes serving the same route, which is the real scenario.
    app.add_url_rule("/ping", "ping", limiter.limit("3 per minute")(endpoint_fn))
    return app


def test_two_workers_share_redis_backed_rate_limit(fake_redis_pool):
    def ping():
        return "pong"

    # flask-limiter's moving-window counter runs through a server-side Lua
    # script (EVAL/EVALSHA). Some fakeredis builds in CI/sandboxes lack Lua
    # scripting support (no `lupa`) and raise ResponseError("unknown command
    # 'evalsha'"); flask-limiter then swallows that into an HTTP 500 rather
    # than re-raising, so we probe the backend for Lua support UP FRONT and
    # skip cleanly. This is a limitation of the *fake* backend, not of the
    # rate-limit code under test -- a real Redis (or fakeredis+lupa) runs the
    # path below for real.
    try:
        redis.Redis(connection_pool=_pool_for(fake_redis_pool)).eval("return 1", 0)
    except redis.exceptions.ResponseError as e:
        pytest.skip(f"fakeredis in this environment lacks Lua/EVAL support: {e}")

    storage_options = {"connection_pool": _pool_for(fake_redis_pool)}
    worker_a = _make_limited_app("redis://localhost:6379/0", storage_options, ping).test_client()
    storage_options_b = {"connection_pool": _pool_for(fake_redis_pool)}
    worker_b = _make_limited_app("redis://localhost:6379/0", storage_options_b, ping).test_client()

    # 3 requests allowed total, split across two "workers" -- if they didn't
    # share state (e.g. still in-memory), each would independently allow 3
    # and this test would see 6 total 200s instead of 3.
    r1 = worker_a.get("/ping")
    r2 = worker_b.get("/ping")
    r3 = worker_a.get("/ping")
    assert [r1.status_code, r2.status_code, r3.status_code] == [200, 200, 200]

    r4 = worker_b.get("/ping")
    assert r4.status_code == 429, \
        "4th request across two independent Limiter instances should be " \
        "rejected if -- and only if -- they share state through Redis"


def test_memory_backend_does_not_share_across_instances():
    """Sanity control: prove the *default* (memory://) does NOT share state
    across independent instances, so the redis:// test above is actually
    demonstrating something real rather than a fluke of flask-limiter's
    defaults."""
    def ping():
        return "pong"

    worker_a = _make_limited_app("memory://", {}, ping).test_client()
    worker_b = _make_limited_app("memory://", {}, ping).test_client()

    for _ in range(3):
        assert worker_a.get("/ping").status_code == 200
    # worker_b has its own independent in-memory counter -- unaffected by
    # worker_a's requests, even though it's the same endpoint name.
    assert worker_b.get("/ping").status_code == 200


# ---------------------------------------------------------------------------
# 2. app.py's actual wiring: RATELIMIT_STORAGE_URI env var really does flow
#    into the app's real Limiter and real rate-limited routes.
#
# This only needs to prove the URI is honored and a Redis-backed storage
# class gets constructed -- not run a full request through it (that's
# already proven functionally, via the connection-pool approach, in
# section 1 above). Constructing a limits RedisStorage never opens a
# network connection by itself (redis-py's `register_script` is lazy and
# doesn't hit the wire until first call), so a bare `TcpFakeServer` --
# started but never sent a scripted command -- is stable enough here even
# though it isn't reliable for the full Lua-scripted `.incr()` path used
# in section 1.
# ---------------------------------------------------------------------------

@pytest.fixture
def fake_redis_server():
    import threading
    from fakeredis import TcpFakeServer

    server = TcpFakeServer(("127.0.0.1", 0), server_type="redis")
    port = server.socket.getsockname()[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"redis://127.0.0.1:{port}/0"
    server.shutdown()
    thread.join(timeout=5)


def test_app_py_honors_ratelimit_storage_uri_env_var(fake_redis_server, monkeypatch, tmp_path):
    monkeypatch.setenv("RATELIMIT_STORAGE_URI", fake_redis_server)
    # isolate from any real registry/scan state on disk
    monkeypatch.chdir(tmp_path)

    import app as appmod
    importlib.reload(appmod)
    try:
        assert appmod.RATELIMIT_STORAGE_URI == fake_redis_server
        assert "redis" in str(type(appmod.limiter._storage)).lower(), \
            f"expected a Redis-backed storage, got {type(appmod.limiter._storage)}"
    finally:
        # restore the module to its default (memory://) state so later
        # tests in the same pytest session aren't affected by this reload
        monkeypatch.delenv("RATELIMIT_STORAGE_URI", raising=False)
        importlib.reload(appmod)
        assert appmod.RATELIMIT_STORAGE_URI == "memory://"


def test_app_py_defaults_to_memory_when_env_var_unset(monkeypatch, tmp_path):
    monkeypatch.delenv("RATELIMIT_STORAGE_URI", raising=False)
    monkeypatch.chdir(tmp_path)

    import app as appmod
    importlib.reload(appmod)
    assert appmod.RATELIMIT_STORAGE_URI == "memory://"
    assert "memory" in str(type(appmod.limiter._storage)).lower()
