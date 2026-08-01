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
- Three verbs: authenticate / authorize / verify.
- Real-time revocation: flip status; next verify() reports revoked with no change
  to the deployed code.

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
    tests/
      test_qrl.py              Pytest suite (gate + registry lifecycle)
      hostile_logos.py          Hostile-logo stress harness
    mockups/                  Design/branding reference assets
    pyproject.toml            Packaging metadata (installable via `pip install -e .`)
    requirements.txt          Pinned dependency versions (source of truth)
    Makefile                  install / test / demo / run / clean targets

## Honest scope (MVP vs real)
- Branding = contrast-guarded center overlay at high ECC. Deeper logo-derived
  per-module synthesis (Stage C) is future work; swaps into engine._overlay_logo
  without touching the gate/registry/revocation.
- Registry storage = local JSON. Phase 1+ swaps for Postgres/Supabase behind the
  same interface; add auth, registrant KYC (Twilio Verify), HTTP resolver /c/<id>.
- Decoding uses OpenCV. Before any pilot: add a 2nd independent decoder + real
  phone low-light camera tests.
- No `pyproject.toml`/packaging existed before this pass; this is Phase 1
  deploy-readiness only (installability, pinned deps, a Makefile) — it does not
  change any engine, registry, KYC, or app logic.
