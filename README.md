# QRL MVP — Phase 1 (engine + registry)

> **Private repository — pre-patent-filing.** This code implements
> patent-pending mechanisms (the verification gate, the signed/revocable
> credential registry). Do not make this repository public, do not share it
> outside the team, and do not publish the `qrl-engine` package to a public
> index (PyPI or otherwise) until cleared post-filing.

Runnable proof of the QRL spine: a verification-gated branded QR generator and a
signed, revocable issuing registry. The defensible core from the strategy plan.

## Demonstrates
- Generation GATE: engine decodes its own output; only returns a branded code a
  standard decoder reads back to the exact payload; grows the logo as large as it
  can while staying decodable; records achieved coverage (decode-margin proxy);
  raises LogoTooDifficult rather than ship a broken code.
- Signed governing record (Ed25519): tampering fails verification; a copied ID or
  edited store cannot be forged.
- Three DISTINCT protocols behind the three usage verbs (not one check with
  three labels -- see `qrl_engine/registry.py`, tested end-to-end in
  `tests/test_protocols.py`):
    - **verify(code_id)** -- stateless "is this a genuine, active credential?"
      read. What the public resolver page (`/c/<code_id>`) shows anyone who
      scans the code.
    - **authorize(code_id, action)** -- same base validity check, PLUS a scope
      check against the credential's signed `authorized_actions` list. A
      valid, active, genuine credential is still denied if the requested
      action isn't in its scope, or if it never declared "authorize" as a
      usage mode. Real authoriZation, not just authentication.
    - **authenticate(code_id)** -- a two-step challenge-response protocol
      (`authenticate_start` issues a short-lived, single-use, HMAC-signed
      token; `authenticate_check` redeems it), structurally different from
      the other two single-call reads. Proves a live round trip against this
      specific code_id happened just now, exactly once -- a stale, guessed,
      or replayed code_id/token can't pass. (Honest scope: this proves
      single-use freshness, not yet full physical-possession/device-binding
      proof -- see the module docstring in `registry.py`.)
- Real-time revocation: flip status; every protocol above reports revoked
  immediately, with no change to the deployed code.

## Quickstart

Requires Python 3.9+.

    make install    # creates .venv/ and does `pip install -e .` into it
    make test       # pytest -q  (gate + registry tests)
    make demo       # end-to-end CLI walkthrough; writes qrl_output.png
    make run        # starts the Flask app at http://127.0.0.1:8000
    make clean      # removes __pycache__, .pytest_cache, build artifacts

Equivalent manual steps, if you'd rather not use `make`:

    python3 -m venv .venv
    .venv/bin/pip install -e .
    .venv/bin/python -m pytest -q
    .venv/bin/python demo.py
    .venv/bin/python app.py

`pip install -e .` also registers a `qrl-demo` console script (see
`pyproject.toml`) that runs the same end-to-end walkthrough as `python demo.py`.

### Supabase (registry + scan storage)
`qrl_engine/registry.py` and `qrl_engine/analytics.py` use a real Supabase
Postgres project (via direct PostgREST REST calls, no `supabase-py`
dependency) when `SUPABASE_URL` and `SUPABASE_KEY` env vars are both set;
otherwise they transparently fall back to the local AES-256-GCM-encrypted
JSON stop-gap, so nothing breaks in a plain local run or in tests. (Files
from the earlier Fernet/AES-128 stop-gap are still read transparently for a
smooth upgrade, then rewritten in the new format on next save.)

    export SUPABASE_URL="https://<project-ref>.supabase.co"
    export SUPABASE_KEY="<legacy anon JWT key -- see note below on key format>"

**Dedicated project, not shared.** QRL has its own Supabase project
(`qrl-registry`, org `Rveloz2023's Org`, region `us-east-2`), separate from
any other app. It previously lived in a shared project alongside an
unrelated app's tables (`profiles`, `clients`, `subscriptions`, `devices`,
`alerts`, `scan_reports`, `assignments`) -- moved out deliberately, while
both QRL tables still had 0 rows, to avoid mixing a patent-pending
credential registry's blast radius (RLS policies, service-role key,
billing/admin boundary) with an unrelated app's. See git history around the
"move QRL to a dedicated Supabase project" commit for the full reasoning.

Schema: `credentials` (the signed/revocable governing records) and
`scan_events` (privacy-minimized scan log), both RLS-enabled with policies
scoped to exactly what this service needs -- `anon` role granted `select`
and `insert` on both tables, plus `update` on `credentials` (for
revocation), no `delete` policy on either (confirmed via `pg_policies`, not
assumed). See `qrl_engine/supabase_store.py` for the security tradeoff
notes on using an anon key from a trusted backend.

**Key format matters:** `supabase_store.py`'s `_headers()` sends the same
`SUPABASE_KEY` value as both the `apikey` header and `Authorization: Bearer
<key>`. The `Bearer` path requires Supabase to parse it as a JWT to derive
the `anon` role for RLS -- so this must be the **legacy JWT-format anon
key** (starts with `eyJ...`), not the newer `sb_publishable_...`-format
key. Using the new-format key will authenticate the `apikey` header fine
but break the `Authorization: Bearer` parse.

**`authorized_actions` migration: done, not pending.** The `authorize()`
protocol's scope column (`jsonb default '[]'::jsonb`) is part of the
`credentials` table's schema from creation on the new project -- confirmed
via a live `list_tables(verbose=true)` check, not assumed. No separate
`ALTER TABLE` step is needed for this project. (It was also independently
confirmed already present on the old shared project before the move, via
the same live check -- so this had actually already been applied there
too, ahead of what an earlier note in this file assumed.)

**Honest limitation:** this sandbox's outbound network is allowlisted and
does not permit reaching `*.supabase.co` (confirmed via a direct proxy test:
`403 blocked-by-allowlist`). The schema is live and verified in the real
project (via the Supabase management API), and the integration code is
tested against a local mock server that speaks the same PostgREST protocol
(`tests/test_supabase_store.py`) — but a live network round-trip against the
real project has NOT been verified from this environment. It will work from
any normal deployment with unrestricted outbound HTTPS; confirming that is
part of the still-pending "deploy public HTTPS URL" checklist item.

### Admin auth
`/dashboard`, `/api/revoke/<id>`, and `/dash/revoke/<id>` require HTTP Basic
Auth. Set `ADMIN_USER` / `ADMIN_PASSWORD` env vars for a stable login; if
`ADMIN_PASSWORD` is unset, a random password is generated per process start
and printed to stderr/the server log (not silently defaulted to something
guessable).

Dependency versions are pinned in `requirements.txt` — pulled from a real,
verified-working install (`pip show` / `pip freeze`), not guessed.
`pyproject.toml` reads that file for its dependency list, so there is a single
source of truth for versions.

### Note on the package name
The Python package is named `qrl-engine` purely so `pip install -e .` has a
valid installable identifier. **This is not a trademark or final commercial
naming decision** — the product/registry name "QRL" is still under
evaluation and not locked.

## Project structure

    app.py                 Flask service: KYC-gated issuance, resolver,
                            verify page, scan dashboard
    demo.py                 End-to-end CLI demo: issue -> generate ->
                            decode-verify -> registry-verify -> revoke ->
                            re-verify -> forgery-test
    qrl_engine/
      engine.py              Branded QR generation + verification gate
      registry.py             Signed (Ed25519), revocable credential registry
      analytics.py            Scan logging
      kyc.py                  Registrant identity-verification gate
      security.py              Input validation, at-rest encryption, admin auth
      supabase_store.py        Supabase (PostgREST) storage backend
      challenge_store.py        Single-use nonce tracking for authenticate()
    tests/
      test_qrl.py              Pytest suite (gate + registry lifecycle)
      test_dual_decoder.py     2nd-decoder gate tests
      test_security.py        CSRF / rate-limit / validation / admin-auth tests
      test_supabase_store.py  Supabase integration tests (against a local mock)
      test_rate_limit_redis.py Redis-backed rate-limit storage tests
      test_protocols.py        authenticate/authorize/verify protocol tests
      test_challenge_store.py  Single-use nonce store tests (memory + Redis)
      hostile_logos.py          Hostile-logo stress harness
    mockups/                  Design/branding reference assets
    pyproject.toml            Packaging metadata (installable via `pip install -e .`)
    requirements.txt          Pinned dependency versions (source of truth)
    Makefile                  install / test / demo / run / clean targets

## Honest scope (MVP vs real)
- Branding = contrast-guarded center overlay at high ECC. Deeper logo-derived
  per-module synthesis (Stage C) is future work; swaps into engine._overlay_logo
  without touching the gate/registry/revocation.
- Registry storage: real Supabase Postgres when `SUPABASE_URL`/`SUPABASE_KEY`
  are set (see "Supabase" section above), local AES-256-GCM-encrypted JSON
  otherwise. The Supabase network path is schema-verified and
  mock-server-tested but not yet live-round-trip-tested (sandbox network
  restriction, see above). Registrant KYC via Twilio Verify (adapter already
  exists, just needs live credentials) is still pending.
- Decoding: OpenCV **and** zxing-cpp, required to agree before a candidate is
  accepted (`qrl_engine/engine.py`) — this closed a previously-proven flakiness
  gap in OpenCV alone at ECC level H. Real-phone low-light camera testing has
  still not been done; everything so far is simulated (downscale+blur stress
  test) or desktop-decoder-verified.
- CSRF (Flask-WTF), rate limiting (Flask-Limiter), input validation, and admin
  auth on `/dashboard`/`/api/revoke` are all implemented. Rate limiting
  defaults to in-memory storage (fine for a single process) but now supports
  a shared Redis backend for real multi-worker deploys via the
  `RATELIMIT_STORAGE_URI` env var (e.g. `redis://host:6379/0`) — see
  `app.py`. Verified against a real (not mocked) `limits`/flask-limiter code
  path, including the Lua scripting it depends on, using an in-process
  fakeredis instance (`tests/test_rate_limit_redis.py`); **not yet verified
  against a live production Redis** (no Redis server available in the build
  sandbox — same honest gap as the Supabase network path below). Not yet
  done: real HTTPS deploy, KMS-backed encryption.
- authenticate/authorize/verify are three distinct protocols, not one check
  with three labels (see "Demonstrates" above). The authenticate protocol's
  single-use replay protection has the exact same multi-worker caveat as
  rate limiting: in-memory by default (fine for one process), shared via
  `CHALLENGE_STORAGE_URI=redis://...` for real multi-worker deploys (see
  `qrl_engine/challenge_store.py`), verified against fakeredis the same way.
  `QRL_AUTHN_SECRET` signs authenticate challenge tokens — set it in any
  real deployment (separate from `QRL_KYC_SECRET`, on purpose: distinct
  protocols use distinct key material). authenticate proves single-use
  freshness of a round trip against a code_id; it does not yet prove
  physical possession of the printed/displayed code itself (would need the
  challenge embedded in the code's own payload, or device binding — future
  work, noted in `registry.py`'s module docstring).
- Packaging (`pyproject.toml`, `Makefile`, pinned deps, `Dockerfile`,
  `Procfile`) is Phase 1 deploy-readiness only — it does not change
  engine/registry/KYC/app logic. No live deployment has been done (no cloud
  hosting credentials available in this environment).
