"""
Tests for _overlay_photo() -- the cover-fit overlay used to embed a
member's photo directly into the QR graphic for authorize-mode
credentials (2026-08-28), as opposed to _overlay_logo()'s contain-fit.

The core claim under test: regardless of the photo's original aspect
ratio, the embedded result has ZERO empty/white margin around the photo
content within its designated square -- the photo is cropped to
completely fill the space, never letterboxed.
"""
import numpy as np
from PIL import Image

from qrl_engine.engine import _overlay_photo, _overlay_logo, _make_qr, generate_qrl, HOUSE_COVERAGE


def _solid_photo(w, h, color):
    """A solid-color photo of the given dimensions -- simulates a real
    photo filling its whole frame (unlike the logo tests' pattern-on-
    transparent approach, since a real photo has no transparency)."""
    return Image.new("RGB", (w, h), color)


def _measure_fill(result_img, coverage, target_color, tolerance=30):
    """Crops out the designated coverage-sized square from the result and
    measures what fraction of it matches the target color (within
    tolerance) -- i.e., how completely the space was filled with real
    photo content vs. left as background/white."""
    w, h = result_img.size
    size = max(1, int(w * coverage))
    cx, cy = w // 2, h // 2
    crop = result_img.crop((cx - size // 2, cy - size // 2, cx + size // 2, cy + size // 2)).convert("RGB")
    arr = np.array(crop)
    target = np.array(target_color)
    matches = np.all(np.abs(arr.astype(int) - target.astype(int)) <= tolerance, axis=-1)
    return matches.mean()  # fraction of pixels matching, 0.0-1.0


def test_wide_photo_fills_completely_no_letterbox(tmp_path):
    """A 400x100 (4:1 wide) photo, embedded via cover-fit, must fill
    essentially the ENTIRE designated square with photo content -- no
    white letterbox strips above/below, unlike the logo's contain-fit
    which would deliberately leave padding for a shape this extreme."""
    base_qr, n = _make_qr("https://example.com/test", "H")
    wide_photo = _solid_photo(400, 100, (200, 30, 30))
    result = _overlay_photo(base_qr, wide_photo, HOUSE_COVERAGE)
    fill_fraction = _measure_fill(result, HOUSE_COVERAGE, (200, 30, 30))
    assert fill_fraction > 0.95, (
        f"only {fill_fraction:.1%} of the designated space was filled with photo content -- "
        f"expected >95% (cover-fit should leave essentially no empty margin)"
    )


def test_tall_photo_fills_completely_no_letterbox(tmp_path):
    base_qr, n = _make_qr("https://example.com/test", "H")
    tall_photo = _solid_photo(100, 400, (30, 30, 200))
    result = _overlay_photo(base_qr, tall_photo, HOUSE_COVERAGE)
    fill_fraction = _measure_fill(result, HOUSE_COVERAGE, (30, 30, 200))
    assert fill_fraction > 0.95


def test_square_photo_fills_completely(tmp_path):
    base_qr, n = _make_qr("https://example.com/test", "H")
    square_photo = _solid_photo(200, 200, (30, 200, 30))
    result = _overlay_photo(base_qr, square_photo, HOUSE_COVERAGE)
    fill_fraction = _measure_fill(result, HOUSE_COVERAGE, (30, 200, 30))
    assert fill_fraction > 0.98  # square should be near-perfect


def test_photo_cover_fit_genuinely_different_from_logo_contain_fit(tmp_path):
    """Direct comparison: the SAME wide, non-square image, run through
    both overlay functions, must produce measurably different fill
    completeness -- proving cover-fit and contain-fit are actually
    different code paths with different results, not accidentally
    identical."""
    base_qr, n = _make_qr("https://example.com/test", "H")
    wide_image = _solid_photo(400, 100, (150, 75, 200))

    cover_result = _overlay_photo(base_qr, wide_image, HOUSE_COVERAGE)
    contain_result = _overlay_logo(base_qr, wide_image, HOUSE_COVERAGE)

    cover_fill = _measure_fill(cover_result, HOUSE_COVERAGE, (150, 75, 200))
    contain_fill = _measure_fill(contain_result, HOUSE_COVERAGE, (150, 75, 200))

    assert cover_fill > 0.95, "cover-fit should nearly completely fill the space"
    assert contain_fill < 0.5, "contain-fit should leave substantial white padding for a 4:1 wide image"
    assert cover_fill > contain_fill + 0.3, "cover-fit must fill meaningfully more than contain-fit for the same input"


def test_photo_never_stretched_only_cropped(tmp_path):
    """Confirms cover-fit crops rather than distorts: take a photo with a
    distinctive off-center feature and confirm the CENTER of the crop
    still shows undistorted, correctly-proportioned content (a stretched
    image would show visible skew in a checkerboard-style pattern; a
    cropped one preserves true proportions in whatever remains)."""
    # A photo with a perfect circle in the center -- a stretched/distorted
    # cover-fit would turn this into an ellipse; a correctly cropped one
    # keeps it a circle (cropping only removes edges, never distorts what
    # remains).
    w, h = 300, 150
    img = Image.new("RGB", (w, h), (255, 255, 255))
    arr = np.array(img)
    yy, xx = np.ogrid[:h, :w]
    cx, cy, r = w // 2, h // 2, min(w, h) // 3
    mask = (xx - cx) ** 2 + (yy - cy) ** 2 <= r ** 2
    arr[mask] = [20, 20, 20]
    circle_photo = Image.fromarray(arr)

    base_qr, n = _make_qr("https://example.com/test", "H")
    result = _overlay_photo(base_qr, circle_photo, HOUSE_COVERAGE)

    # Measure the cropped circle's width and height in the output -- if it
    # were stretched/distorted, these would differ; if only cropped, a
    # circle stays a circle (equal width/height) wherever it survives the
    # crop.
    result_w, result_h = result.size
    size = max(1, int(result_w * HOUSE_COVERAGE))
    cx2, cy2 = result_w // 2, result_h // 2
    crop = result.crop((cx2 - size // 2, cy2 - size // 2, cx2 + size // 2, cy2 + size // 2)).convert("RGB")
    arr2 = np.array(crop)
    dark_mask = np.all(arr2 < 60, axis=-1)
    ys, xs = np.where(dark_mask)
    assert len(xs) > 0, "the dark circle content must survive the crop"
    circle_w = xs.max() - xs.min() + 1
    circle_h = ys.max() - ys.min() + 1
    ratio = circle_w / circle_h
    assert 0.85 < ratio < 1.15, (
        f"circle aspect ratio after crop is {ratio:.2f} -- expected close to 1.0 "
        f"(a true crop preserves proportions; a stretch would distort this)"
    )


def test_generate_qrl_use_cover_fit_still_decodes():
    """End-to-end: a photo run through the real generate_qrl() with
    use_cover_fit=True must still pass the actual dual-decoder +
    stress-test verification gate, same as the logo path always has."""
    wide_photo = _solid_photo(400, 120, (100, 150, 200))
    img, report = generate_qrl("https://example.com/photo-cover-test", logo=wide_photo, use_cover_fit=True)
    assert report.robust
    assert report.logo_coverage > 0.0
