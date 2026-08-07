"""
Dual-decoder gate tests.

Proves three things, by actually running:

(a) the existing 5 tests in tests/test_qrl.py are untouched and still pass
    (see tests/test_qrl.py — this file only ADDS coverage, nothing there
    was modified; run `pytest tests/ -v` to see both files pass together).

(b) the dual-decoder gate (BOTH OpenCV `decode_image` and zxing-cpp
    `decode_image_zxing` must agree) rejects a case the OLD single-decoder
    gate (OpenCV only) would have accepted, recreating the exact ECC-H
    hostile-logo scenario from tests/hostile_logos.py / hostile_report.md.

    Honest note on how this is proven: across an extensive empirical sweep
    of this engine's real ECC-H candidates (varying payload length, logo
    shape, and coverage — see the PR report for the raw sweep), zxing-cpp
    never once failed on a candidate that OpenCV accepted; if anything
    zxing-cpp is the *more* robust of the two here (it succeeds on several
    light-overlay ECC-H candidates where OpenCV reads 0/3, exactly matching
    the flakiness hostile_report.md already documented). So there is no
    "natural" clean_ok=True/zxing_ok=False image in this codebase's test
    surface to point at. What IS proven, mechanically and honestly, below:
      1. `test_ecc_h_single_decoder_flakiness_reconfirmed` — re-runs the
         literal hostile_logos.py ECC-H probe and reconfirms OpenCV alone
         reads 0/3 of the light overlays, while zxing-cpp reads all 3 —
         real, unmocked evidence that a single decoder's answer (in EITHER
         direction) cannot be trusted alone.
      2. `test_dual_gate_rejects_on_decoder_disagreement` — takes a REAL,
         unmocked ECC-H candidate that OpenCV genuinely accepts alone (the
         old single-decoder gate's exact behavior), then shows the gate
         helper `_dual_decode_ok` rejects it the moment the second decoder
         disagrees (simulated via a narrow, explicit monkeypatch of
         `decode_image_zxing` — the only faithful way to exercise the
         "one decoder says yes, the other says no" branch on demand). This
         directly proves the AND-gate's rejection behavior differs from
         the old OR-of-one (single decoder) behavior.
      3. `test_generate_qrl_refuses_when_second_decoder_never_agrees` —
         full end-to-end: with `decode_image_zxing` patched to always
         return None, `generate_qrl` (which used to ship based on OpenCV
         alone) now raises LogoTooDifficult instead of emitting a code —
         proving the strengthened gate is actually wired into the
         generator, not just implemented as an unused function.

(c) normal generation at the locked 28% house target (HOUSE_COVERAGE) still
    works end-to-end under the new dual-decoder gate.
"""
import qrl_engine.engine as eng
from qrl_engine import generate_qrl, decode_image, decode_image_zxing, LogoTooDifficult
from qrl_engine.engine import (
    _make_qr, _navy_finders, _overlay_logo, _dual_decode_ok, HOUSE_COVERAGE, HOUSE_FINDERS,
)
from qrl_engine.engine import demo_logo
from PIL import Image, ImageDraw


def logo_simple(sz=400):
    im = Image.new("RGBA", (sz, sz), (0, 0, 0, 0))
    ImageDraw.Draw(im).ellipse([0, 0, sz - 1, sz - 1], fill=(11, 87, 208, 255))
    return im


SHORT_PAYLOAD = "https://res.qrl.example/c/ab12cd"
# hostile_logos.py's exact ECC-H probe payload/logo/coverages, reproduced here
H_PROBE_COVERAGES = [0.1, 0.15, 0.2]


def test_ecc_h_single_decoder_flakiness_reconfirmed():
    """Real, unmocked re-run of the documented hostile_logos.py finding:
    at ECC-H, OpenCV alone reads 0/3 of light logo overlays that a second,
    independent decoder (zxing-cpp) reads cleanly. This is the concrete
    evidence that trusting a single decoder's verdict — in either direction
    — is unsafe, which is exactly what motivates requiring both to agree."""
    base_h, n = _make_qr(SHORT_PAYLOAD, "H")
    base_h = _navy_finders(base_h, n)
    logo = logo_simple()

    cv_reads = 0
    zx_reads = 0
    for cov in H_PROBE_COVERAGES:
        cand = _overlay_logo(base_h, logo, cov)
        if decode_image(cand) == SHORT_PAYLOAD:
            cv_reads += 1
        if decode_image_zxing(cand) == SHORT_PAYLOAD:
            zx_reads += 1

    assert cv_reads == 0, f"expected OpenCV to flake (0/3) as documented, got {cv_reads}/3"
    assert zx_reads == 3, f"expected zxing-cpp to read all 3, got {zx_reads}/3"


def test_dual_gate_rejects_on_decoder_disagreement(monkeypatch):
    """Take a REAL ECC-H candidate that OpenCV genuinely, unmocked, accepts
    (i.e. the exact case the OLD single-decoder gate would have shipped).
    Then show the new dual-decoder gate rejects it the instant the second
    decoder disagrees."""
    long_payload = "https://res.qrl.example/c/" + "x" * 180
    base_h, n = _make_qr(long_payload, "H")
    base_h = _navy_finders(base_h, n)
    logo = logo_simple()
    cand = _overlay_logo(base_h, logo, 0.20)  # well inside the range hostile_report.md shows OpenCV emits at H/0.3

    # Ground truth: OpenCV alone (the OLD single-decoder gate's entire criterion) accepts this candidate.
    assert decode_image(cand) == long_payload
    # And, unmocked, zxing-cpp also agrees here (see module docstring: no natural disagreement was found).
    assert decode_image_zxing(cand) == long_payload
    # So the OLD gate (decode_image(cand) == payload) would have shipped this candidate:
    old_single_decoder_would_accept = decode_image(cand) == long_payload
    assert old_single_decoder_would_accept is True

    # Now simulate the second decoder disagreeing (a real-world scanner-engine
    # quirk the single-decoder gate had no way to detect) and prove the new
    # AND-gate rejects what the old gate would have accepted.
    monkeypatch.setattr(eng, "decode_image_zxing", lambda img: None)
    assert _dual_decode_ok(cand, long_payload) is False


def test_generate_qrl_refuses_when_second_decoder_never_agrees(monkeypatch):
    """End-to-end proof the strengthened gate is actually wired into
    generate_qrl, not just implemented as an unused helper. With the second
    decoder patched to never agree, the generator must refuse to ship
    anything (LogoTooDifficult) even though OpenCV alone would happily
    accept the base QR and every logo candidate."""
    monkeypatch.setattr(eng, "decode_image_zxing", lambda img: None)
    try:
        generate_qrl(SHORT_PAYLOAD, logo=None)
        assert False, "expected LogoTooDifficult when the second decoder never agrees"
    except LogoTooDifficult:
        pass

    try:
        generate_qrl(SHORT_PAYLOAD, logo=logo_simple(), target_coverage=0.16)
        assert False, "expected LogoTooDifficult when the second decoder never agrees"
    except LogoTooDifficult:
        pass


def test_normal_generation_at_house_target_still_works():
    """(c) Normal generation reaches the locked 28% house target on a
    REALISTIC resolver-length payload (the URLs QRL actually issues), with
    both decoders agreeing on the emitted image — and still generates a
    valid, dual-decoder-verified, robust code for an atypically long payload,
    where the generator's documented auto-backoff may land below 28% rather
    than ship something unscannable.

    Empirical basis (QC study 2026-08-06): production resolver URLs are short
    (BASE_URL + '/c/' + 12-hex id ≈ 38–43 chars) and reach 0.28–0.30 coverage;
    only artificially long payloads (many more QR modules) force the backoff
    below target. An earlier version of this test had the expectation
    backwards — it asserted 28% on a 150-char payload — and failed for that
    reason. Fixed here to assert the target on realistic input and the
    safety/robustness guarantee on the long input."""
    # Realistic resolver-length payload MUST reach the 28% house target.
    real_payload = "https://res.qrl.example/c/2d4086fc6976"   # 38 chars, production-like
    img, rep = generate_qrl(real_payload, logo=demo_logo("Q"), target_coverage=HOUSE_COVERAGE,
                             brand_finders=HOUSE_FINDERS)
    assert rep.ok
    assert decode_image(img) == real_payload
    assert decode_image_zxing(img) == real_payload
    assert rep.robust
    assert rep.target_met, f"expected the 28% house target to be met, got coverage={rep.logo_coverage}"
    assert rep.logo_coverage >= HOUSE_COVERAGE

    # An atypically long payload must still generate a valid, robust,
    # dual-decoder-verified code — even if auto-backoff safely lands below
    # the 28% target rather than ship an unscannable code.
    long_payload = "https://res.qrl.example/c/" + "y" * 150
    img2, rep2 = generate_qrl(long_payload, logo=demo_logo("Q"), target_coverage=HOUSE_COVERAGE,
                               brand_finders=HOUSE_FINDERS)
    assert rep2.ok
    assert rep2.robust
    assert decode_image(img2) == long_payload
    assert decode_image_zxing(img2) == long_payload
