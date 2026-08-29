"""
QRL generation engine — house style: navy 3-finder signature + center logo,
verification-gated with a real-world ROBUSTNESS test.

Guarantee: never emit a code that fails to decode. The gate now checks each
candidate both (a) clean and (b) under a stress transform (downscale + blur,
simulating a phone camera at distance), and keeps the largest logo that passes
BOTH — so the target 28% only ships when it's genuinely reliable, else it
auto-backs off. Fails loud (LogoTooDifficult) if nothing safe is possible.

DUAL-DECODER GATE: tests/hostile_logos.py documented that the single OpenCV
decoder (decode_image) is flaky at ECC level "H" (0/3 successful reads on
light logo overlays in a controlled test — see hostile_report.md). Trusting
one decoder's "yes" as proof a code is really scannable is risky: a
decoder-specific quirk could ship a code that reads fine to OpenCV but fails
on the scanner engines real phones actually use. To close that gap, every
acceptance decision in the gate (clean decode AND the stress/robustness
decode) now requires BOTH an independent decoder (zxing-cpp, via
decode_image_zxing) and the original OpenCV decoder (decode_image) to agree
on the exact payload. Either decoder alone can veto a candidate; only mutual
agreement passes. This is a strictly more conservative acceptance rule than
the old single-decoder gate: it can only reject candidates the old gate would
have shipped, never accept ones it would have rejected.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional
import numpy as np
import cv2
import zxingcpp
import qrcode
from qrcode.constants import ERROR_CORRECT_L, ERROR_CORRECT_M, ERROR_CORRECT_Q, ERROR_CORRECT_H
from PIL import Image, ImageDraw, ImageFilter

_ECC = {"L": ERROR_CORRECT_L, "M": ERROR_CORRECT_M, "Q": ERROR_CORRECT_Q, "H": ERROR_CORRECT_H}
BOX, BORDER = 10, 4
NAVY = (11, 26, 74)

# House defaults (locked with the founder): navy signature finders, 28% target logo, robust gate.
HOUSE_COVERAGE = 0.28
HOUSE_FINDERS = "navy"


class LogoTooDifficult(Exception):
    pass


@dataclass
class DecodeReport:
    ok: bool
    decoded: Optional[str]
    ecc_level: str
    logo_coverage: float
    target_met: bool
    attempts: int
    robust: bool = True          # passed the stress test
    finders: Optional[str] = None


def _make_qr(payload: str, ecc_level: str):
    qr = qrcode.QRCode(error_correction=_ECC[ecc_level], box_size=BOX, border=BORDER)
    qr.add_data(payload); qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    return img, qr.modules_count


def _finder_boxes(n):
    px = lambda m: (BORDER + m) * BOX
    return [(px(0), px(0), px(7), px(7)),
            (px(n-7), px(0), px(n), px(7)),
            (px(0), px(n-7), px(7), px(n))]


def _navy_finders(img, n, color=NAVY):
    """Recolor the 3 finders (signature look). Geometry untouched -> still scannable."""
    a = np.array(img)
    for (x0, y0, x1, y1) in _finder_boxes(n):
        r = a[y0:y1, x0:x1]; r[r[:, :, 0] < 128] = color; a[y0:y1, x0:x1] = r
    return Image.fromarray(a)


def _overlay_logo(qr_img, logo_img, coverage):
    """Places the customer logo in the center of the QR code.

    IMPORTANT: preserves the logo's original aspect ratio. Regardless of the
    input logo's dimensions or shape (wide rectangle, tall rectangle,
    non-square of any kind), it is scaled to FIT WITHIN the designated
    square region (a "contain" fit) rather than being force-stretched to
    fill that square exactly. Before this fix, .resize((size, size)) forced
    every logo into a perfect square, distorting anything that wasn't
    already square. A square logo is unaffected by this fix either way,
    since fitting a square within a square needs no aspect-ratio
    adjustment -- only non-square logos actually change behavior."""
    qr_w, qr_h = qr_img.size
    size = max(1, int(qr_w * coverage))
    logo = logo_img.convert("RGBA")
    logo.thumbnail((size, size), Image.LANCZOS)  # contain-fit; preserves aspect ratio
    lw, lh = logo.size
    pad = int(size * 1.18)
    bg = Image.new("RGBA", (pad, pad), (255, 255, 255, 255))
    # Center the (possibly non-square) logo within the square white pad area.
    bg.paste(logo, ((pad - lw) // 2, (pad - lh) // 2), logo)
    out = qr_img.convert("RGBA")
    out.paste(bg, ((qr_w-pad)//2, (qr_h-pad)//2), bg)
    return out.convert("RGB")


def _overlay_photo(qr_img, photo_img, coverage):
    """Places a member's identity photo in the center of the QR code.

    Deliberately uses "cover" fit -- the OPPOSITE of _overlay_logo()'s
    "contain" fit -- crops the photo to completely fill the designated
    square region, with zero empty margin/padding on any side, rather than
    letterboxing a non-square photo the way a business logo is handled.
    This is the correct choice specifically for a face: a person is
    usually centered in their own photo, so cropping the edges (e.g. a
    wide photo loses some background on left/right) is fine and even
    desirable -- unlike a business logo, where losing any part of the
    design would be a real problem. Never stretches/distorts the photo
    either way -- cropping, not squashing, is how the aspect ratio
    mismatch gets resolved here.

    2026-08-28: added specifically so a member's photo -- not just the
    business logo -- can be embedded directly in the QR graphic itself for
    authorize-mode (access-control) credentials, per Rafael's explicit
    request that the photo fill the whole designated space with no
    surrounding margin."""
    qr_w, qr_h = qr_img.size
    size = max(1, int(qr_w * coverage))
    photo = photo_img.convert("RGBA")
    pw, ph = photo.size
    # Scale up (never down-then-up) so the SHORTER side exactly matches
    # `size`, then center-crop the longer side down to `size` too -- this
    # is the standard "cover" algorithm: guarantees the full size x size
    # square is filled with real photo content, no transparent/white gaps.
    scale = size / min(pw, ph)
    scaled = photo.resize((max(1, round(pw * scale)), max(1, round(ph * scale))), Image.LANCZOS)
    sw, sh = scaled.size
    left = (sw - size) // 2
    top = (sh - size) // 2
    cropped = scaled.crop((left, top, left + size, top + size))
    pad = int(size * 1.18)
    bg = Image.new("RGBA", (pad, pad), (255, 255, 255, 255))
    bg.paste(cropped, ((pad - size) // 2, (pad - size) // 2), cropped)
    out = qr_img.convert("RGBA")
    out.paste(bg, ((qr_w - pad) // 2, (qr_h - pad) // 2), bg)
    return out.convert("RGB")


def decode_image(img) -> Optional[str]:
    """Primary decoder (OpenCV). Kept as-is for backward compatibility with
    app.py / demo.py, which call this directly."""
    gray = cv2.cvtColor(np.array(img.convert("RGB")), cv2.COLOR_RGB2GRAY)
    data, _, _ = cv2.QRCodeDetector().detectAndDecode(gray)
    return data if data else None


def decode_image_zxing(img) -> Optional[str]:
    """Second, independent decoder (zxing-cpp). Used by the verification gate
    as a cross-check on decode_image() — see module docstring."""
    arr = np.array(img.convert("RGB"))
    try:
        results = zxingcpp.read_barcodes(arr)
    except Exception:
        return None
    for r in results:
        if getattr(r, "text", None):
            return r.text
    return None


def _dual_decode_ok(img, payload) -> bool:
    """The actual verification gate: a candidate only passes if BOTH
    independent decoders (OpenCV and zxing-cpp) decode it back to the exact
    payload. This is what closes the ECC-H flakiness gap documented in
    hostile_report.md — a single decoder's success is no longer sufficient."""
    return decode_image(img) == payload and decode_image_zxing(img) == payload


def _stress_decode(img, payload) -> bool:
    """Simulate a real capture: downscale to ~220px, blur, upscale, then
    require BOTH decoders to still agree on the payload."""
    w, h = img.size
    small = img.convert("RGB").resize((220, 220))
    small = small.filter(ImageFilter.GaussianBlur(0.7))
    up = small.resize((w, h))
    return _dual_decode_ok(up, payload)


def generate_qrl(payload, logo=None, target_coverage=HOUSE_COVERAGE,
                 brand_finders=HOUSE_FINDERS, robust=True, use_cover_fit=False):
    """use_cover_fit=True switches from _overlay_logo()'s contain-fit
    (preserves the whole image, adds padding if not square -- correct for
    a business logo, where losing part of the design would be wrong) to
    _overlay_photo()'s cover-fit (crops to completely fill the space, no
    padding -- correct for a member's face, where centered cropping is
    fine and a better visual result than white padding around a person's
    photo). Same verification-gate loop either way; only the overlay
    function differs."""
    overlay_fn = _overlay_photo if use_cover_fit else _overlay_logo
    attempts = 0

    if logo is None:
        img, n = _make_qr(payload, "M")
        if brand_finders == "navy":
            img = _navy_finders(img, n)
        attempts += 1
        if not _dual_decode_ok(img, payload):                    # dual-decoder gate
            raise LogoTooDifficult("Base QR failed self-decode.")
        return img, DecodeReport(True, payload, "M", 0.0, True, attempts, True, brand_finders)

    best = None
    for ecc_level in ("H", "Q", "M"):
        base, n = _make_qr(payload, ecc_level)
        if brand_finders == "navy":
            base = _navy_finders(base, n)
        last_ok, last_cov = None, 0.0
        for cov in [c/100 for c in range(6, 60, 2)]:
            cand = overlay_fn(base, logo, cov)
            attempts += 1
            clean_ok = _dual_decode_ok(cand, payload)            # the gate: BOTH decoders must agree
            robust_ok = (not robust) or (_stress_decode(cand, payload) if clean_ok else False)
            if clean_ok and robust_ok:
                last_ok, last_cov = cand, cov
            else:
                break
        if last_ok is not None:
            met = last_cov >= target_coverage
            rep = DecodeReport(True, payload, ecc_level, round(last_cov, 3), met, attempts, True, brand_finders)
            if met:
                return last_ok, rep
            if best is None:
                best = (last_ok, rep)
    if best is not None:
        return best
    raise LogoTooDifficult(f"Could not brand payload safely (len={len(payload)}).")


import os as _os
_ASSETS_DIR = _os.path.join(_os.path.dirname(__file__), "assets")
_FONT_BOLD = _os.path.join(_ASSETS_DIR, "Outfit-Bold.ttf")


def demo_logo(letter="Q", size=420):
    """Default center-badge shown when a registrant doesn't upload their own
    logo: a navy trust mark with the QRL wordmark, a thin divider, and a
    small-caps subtitle (typically the entity name/initial). Matches the
    house style (navy = same value as the finder-pattern recolor) so the
    fallback badge and the branded finders always look like one system.
    Falls back to PIL's bundled default font if the Outfit ttf can't be
    loaded, so a missing asset never hard-crashes issuance."""
    im = Image.new("RGBA", (size, size), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, size-1, size-1], radius=int(size*0.22), fill=(*NAVY, 255))

    subtitle = (letter or "Q").strip().upper()[:14] or "Q"

    from PIL import ImageFont
    try:
        word_font = ImageFont.truetype(_FONT_BOLD, int(size*0.30))
        sub_font = ImageFont.truetype(_FONT_BOLD, int(size*0.082))
    except Exception:
        word_font = ImageFont.load_default(size=int(size*0.30))
        sub_font = ImageFont.load_default(size=int(size*0.10))

    cx = size / 2
    d.text((cx, size*0.40), "QRL", fill=(255, 255, 255, 255), anchor="mm", font=word_font)

    line_w = size * 0.30
    line_y = size * 0.565
    d.line([(cx - line_w/2, line_y), (cx + line_w/2, line_y)],
           fill=(255, 255, 255, 200), width=max(2, int(size*0.006)))

    # tracked (letter-spaced) small-caps subtitle, centered
    tracking = size * 0.018
    widths = [d.textlength(ch, font=sub_font) for ch in subtitle]
    total_w = sum(widths) + tracking * max(0, len(subtitle)-1)
    x = cx - total_w/2
    sub_y = size * 0.665
    for ch, w in zip(subtitle, widths):
        d.text((x, sub_y), ch, fill=(255, 255, 255, 230), font=sub_font, anchor="lm")
        x += w + tracking

    return im
