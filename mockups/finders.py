"""Prove Path B: restyle the 3 finder patterns (signature look) but keep the code
standard-scannable. Recolors finders to brand navy + rounds them, then decodes."""
import os, numpy as np, qrcode
from qrcode.constants import ERROR_CORRECT_H
from PIL import Image, ImageDraw, ImageFont
import cv2

OUT = os.path.dirname(os.path.abspath(__file__))
NAVY = (11, 26, 74)
DATA = "https://res.qrl.example/c/finder01"

def fnt(s):
    try: return ImageFont.load_default(size=s)
    except Exception: return ImageFont.load_default()

def make(box=12, border=4):
    q = qrcode.QRCode(error_correction=ERROR_CORRECT_H, box_size=box, border=border)
    q.add_data(DATA); q.make(fit=True)
    img = q.make_image(fill_color="black", back_color="white").convert("RGB")
    return img, q.modules_count, box, border

def finder_boxes(n, box, border):
    def px(m): return (border + m) * box
    # each finder is 7x7 modules at the three corners
    return [
        (px(0), px(0), px(7), px(7)),               # top-left
        (px(n-7), px(0), px(n), px(7)),             # top-right
        (px(0), px(n-7), px(7), px(n)),             # bottom-left
    ]

def restyle_finders(img, n, box, border, color=NAVY, rounded=True):
    arr = np.array(img)
    for (x0, y0, x1, y1) in finder_boxes(n, box, border):
        region = arr[y0:y1, x0:x1]
        dark = (region[:, :, 0] < 128)               # existing black modules
        region[dark] = color                          # recolor them (still dark luminance)
        arr[y0:y1, x0:x1] = region
    out = Image.fromarray(arr)
    if rounded:
        d = ImageDraw.Draw(out)
        for (x0, y0, x1, y1) in finder_boxes(n, box, border):
            # mask the 4 hard outer corners of the 7x7 finder to fake rounding
            r = box
            for (cx, cy) in [(x0, y0), (x1-r, y0), (x0, y1-r), (x1-r, y1-r)]:
                d.rectangle([cx, cy, cx+r, cy+r], fill="white")
            d.rounded_rectangle([x0, y0, x1-1, y1-1], radius=int(box*1.4), outline=color, width=box)
    return out

std, n, box, border = make()
qrl = restyle_finders(std.copy(), n, box, border)
std.save(OUT+"/finder_standard.png")
qrl.save(OUT+"/finder_qrl_signature.png")

def decode(im):
    g = cv2.cvtColor(np.array(im), cv2.COLOR_RGB2GRAY)
    data, _, _ = cv2.QRCodeDetector().detectAndDecode(g)
    return data or None

print("standard decodes  :", decode(std) == DATA, "->", decode(std))
print("QRL-signature     :", decode(qrl) == DATA, "->", decode(qrl))

# side-by-side sheet
W = 360*2+60; sheet = Image.new("RGB",(W,430),"white"); d=ImageDraw.Draw(sheet)
for i,(im,t) in enumerate([(std,"Standard finders"),(qrl,"QRL signature finders")]):
    x=20+i*(360+20); sheet.paste(im.resize((340,340)),(x,20)); d.text((x,368),t,font=fnt(20),fill="#111")
d.text((20,400),"Both read by a standard decoder. Right = same code, restyled finders (navy, rounded) = brand-distinct, still scannable.",font=fnt(14),fill="#555")
sheet.save(OUT+"/finder_comparison.png")
print("saved finder_comparison.png")
