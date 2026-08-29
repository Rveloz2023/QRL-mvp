"""
Tests for _overlay_logo()'s aspect-ratio handling.

The bug this fixes: the old code did logo.resize((size, size)) unconditionally,
force-stretching every logo into a perfect square regardless of its original
shape. A wide rectangular logo got squashed vertically; a tall one got
squashed horizontally. These tests use genuinely non-square logos and
measure the actual pixel content to prove the fix, rather than just
asserting the function runs without error.
"""
import numpy as np
from PIL import Image

from qrl_engine.engine import _overlay_logo, _make_qr, HOUSE_COVERAGE


def _wide_logo(w=300, h=100):
    """A wide rectangle: a solid red block on a transparent background,
    filling the full width but only the middle third of the height. If
    aspect ratio is preserved, the red block's height:width ratio in the
    final output should still look like a wide rectangle, not a square."""
    img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    arr = np.array(img)
    third = h // 3
    arr[third:2 * third, :, :] = [255, 0, 0, 255]  # red band across the middle third
    return Image.fromarray(arr)


def _tall_logo(w=100, h=300):
    """A tall rectangle: mirror of _wide_logo, red band down the middle third
    of the width."""
    img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    arr = np.array(img)
    third = w // 3
    arr[:, third:2 * third, :] = [0, 0, 255, 255]  # blue band down the middle third
    return Image.fromarray(arr)


def _measure_content_bbox(rgba_img):
    """Returns the bounding box (as width, height) of non-transparent pixels
    in an RGBA image -- i.e., how much actual space the visible logo content
    occupies, regardless of the canvas size around it."""
    arr = np.array(rgba_img)
    alpha = arr[:, :, 3]
    ys, xs = np.where(alpha > 10)
    if len(xs) == 0:
        return 0, 0
    return xs.max() - xs.min() + 1, ys.max() - ys.min() + 1


def test_wide_logo_stays_wide_not_stretched_to_square(tmp_path):
    """The core regression test: a 300x100 (3:1 wide) logo, after going
    through _overlay_logo, must still have its content occupying a
    wide (much-wider-than-tall) region -- not a square."""
    base_qr, n = _make_qr("https://example.com/test", "H")
    wide_logo = _wide_logo(300, 100)  # 3:1 aspect ratio
    result = _overlay_logo(base_qr, wide_logo, HOUSE_COVERAGE)

    # Crop back out roughly the logo region (center of the image) to measure
    # the actual pasted logo's aspect ratio, isolated from the QR pattern.
    w, h = result.size
    size = max(1, int(w * HOUSE_COVERAGE))
    pad = int(size * 1.18)
    cx, cy = w // 2, h // 2
    crop = result.crop((cx - pad // 2, cy - pad // 2, cx + pad // 2, cy + pad // 2)).convert("RGBA")

    arr = np.array(crop)
    # Find red-ish pixels (the logo content) rather than white background/black QR.
    red_mask = (arr[:, :, 0] > 180) & (arr[:, :, 1] < 100) & (arr[:, :, 2] < 100)
    ys, xs = np.where(red_mask)
    assert len(xs) > 0, "the red logo content must be visible somewhere in the crop"
    content_w = xs.max() - xs.min() + 1
    content_h = ys.max() - ys.min() + 1
    aspect = content_w / content_h
    # Original was 3:1 wide. After a correct contain-fit, it should still be
    # clearly wide (aspect > 1.5) -- NOT squashed into a square (aspect ~= 1.0),
    # which is what the old .resize((size,size)) bug produced.
    assert aspect > 1.5, (
        f"logo content aspect ratio is {aspect:.2f} (width/height) -- expected a wide "
        f"rectangle (>1.5) preserved from the original 3:1 input, not a square"
    )


def test_tall_logo_stays_tall_not_stretched_to_square(tmp_path):
    """Mirror test: a 100x300 (1:3 tall) logo must stay tall, not get
    stretched into a square."""
    base_qr, n = _make_qr("https://example.com/test", "H")
    tall_logo = _tall_logo(100, 300)
    result = _overlay_logo(base_qr, tall_logo, HOUSE_COVERAGE)

    w, h = result.size
    size = max(1, int(w * HOUSE_COVERAGE))
    pad = int(size * 1.18)
    cx, cy = w // 2, h // 2
    crop = result.crop((cx - pad // 2, cy - pad // 2, cx + pad // 2, cy + pad // 2)).convert("RGBA")

    arr = np.array(crop)
    blue_mask = (arr[:, :, 2] > 180) & (arr[:, :, 0] < 100) & (arr[:, :, 1] < 100)
    ys, xs = np.where(blue_mask)
    assert len(xs) > 0, "the blue logo content must be visible somewhere in the crop"
    content_w = xs.max() - xs.min() + 1
    content_h = ys.max() - ys.min() + 1
    aspect = content_h / content_w  # tall, so measure height/width this time
    assert aspect > 1.5, (
        f"logo content aspect ratio is {aspect:.2f} (height/width) -- expected a tall "
        f"rectangle (>1.5) preserved from the original 1:3 input, not a square"
    )


def test_square_logo_still_fills_designated_area(tmp_path):
    """Confirms the fix doesn't regress the normal case: a genuinely square
    logo should still end up filling (approximately) the full designated
    square coverage area, same as before this fix."""
    base_qr, n = _make_qr("https://example.com/test", "H")
    square_logo = Image.new("RGBA", (200, 200), (0, 255, 0, 255))  # solid green square
    result = _overlay_logo(base_qr, square_logo, HOUSE_COVERAGE)

    w, h = result.size
    expected_size = max(1, int(w * HOUSE_COVERAGE))
    arr = np.array(result.convert("RGBA"))
    green_mask = (arr[:, :, 1] > 180) & (arr[:, :, 0] < 100) & (arr[:, :, 2] < 100)
    ys, xs = np.where(green_mask)
    assert len(xs) > 0
    content_w = xs.max() - xs.min() + 1
    content_h = ys.max() - ys.min() + 1
    # Should be close to the designated square size (within a few px of rounding).
    assert abs(content_w - expected_size) <= 3
    assert abs(content_h - expected_size) <= 3
    # And still genuinely square, not accidentally distorted.
    assert abs(content_w - content_h) <= 3


def test_generate_qrl_still_decodes_with_nonsquare_logo():
    """End-to-end sanity check: a real, oddly-shaped logo must not break
    the actual generation/verification gate (dual-decoder + stress test)."""
    from qrl_engine.engine import generate_qrl
    wide_logo = _wide_logo(400, 120)
    img, report = generate_qrl("https://example.com/end-to-end-test", logo=wide_logo)
    assert report.robust
    assert report.logo_coverage > 0.0
