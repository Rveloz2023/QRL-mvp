# QRL MVP — Phase 1 (engine + registry)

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

## Run
    pip install -r requirements.txt      # add --break-system-packages on some systems
    python demo.py                       # end-to-end; writes qrl_output.png
    pytest -q                            # gate + registry tests

## Honest scope (MVP vs real)
- Branding = contrast-guarded center overlay at high ECC. Deeper logo-derived
  per-module synthesis (Stage C) is future work; swaps into engine._overlay_logo
  without touching the gate/registry/revocation.
- Registry storage = local JSON. Phase 1+ swaps for Postgres/Supabase behind the
  same interface; add auth, registrant KYC (Twilio Verify), HTTP resolver /c/<id>.
- Decoding uses OpenCV. Before any pilot: add a 2nd independent decoder + real
  phone low-light camera tests.
