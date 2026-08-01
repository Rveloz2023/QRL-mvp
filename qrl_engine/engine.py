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
    qr_w, qr_h = qr_img.size
    size = max(1, int(qr_w * coverage))
    logo = logo_img.convert("RGBA").resize((size, size))
    pad = int(size * 1.18)
    bg = Image.new("RGBA", (pad, pad), (255, 255, 255, 255))
    bg.paste(logo, ((pad-size)//2, (pad-size)//2), logo)
    out = qr_img.convert("RGBA")
    out.paste(bg, ((qr_w-pad)//2, (qr_h-pad)//2), bg)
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
                 brand_finders=HOUSE_FINDERS, robust=True):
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
            cand = _overlay_logo(base, logo, cov)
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


def demo_logo(letter="Q", size=420):
    im = Image.new("RGBA", (size, size), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, size-1, size-1], radius=int(size*0.22), fill=(11, 87, 208, 255))
    try:
        from PIL import ImageFont
        f = ImageFont.load_default(size=int(size*0.55))
        d.text((size/2, size/2), letter, fill=(255, 255, 255, 255), anchor="mm", font=f)
    except Exception:
        d.text((size*0.4, size*0.35), letter, fill=(255, 255, 255, 255))
    return im
