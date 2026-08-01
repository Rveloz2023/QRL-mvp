"""Illustrative, ORIGINAL examples of each QR category in the market today.
All are functional codes (mostly -> example.com); none copy any vendor's artwork."""
import os
import qrcode
from qrcode.constants import ERROR_CORRECT_H, ERROR_CORRECT_M
from PIL import Image, ImageDraw, ImageFont
try:
    from qrcode.image.styledpil import StyledPilImage
    from qrcode.image.styles.moduledrawers.pil import RoundedModuleDrawer, CircleModuleDrawer, GappedSquareModuleDrawer
    from qrcode.image.styles.colormasks import RadialGradiantColorMask, SolidFillColorMask
    STYLED = True
except Exception:
    STYLED = False

OUT = os.path.dirname(os.path.abspath(__file__))
def fnt(s):
    try: return ImageFont.load_default(size=s)
    except Exception: return ImageFont.load_default()

def plain(data="https://example.com", fill="black", back="white", ecc=ERROR_CORRECT_M):
    q = qrcode.QRCode(error_correction=ecc, box_size=10, border=3); q.add_data(data); q.make(fit=True)
    return q.make_image(fill_color=fill, back_color=back).convert("RGB")

def styled(data="https://example.com", drawer=None, mask=None):
    if not STYLED: return plain(data)
    q = qrcode.QRCode(error_correction=ERROR_CORRECT_H, box_size=10, border=3); q.add_data(data); q.make(fit=True)
    kw = {}
    if drawer: kw["module_drawer"] = drawer
    if mask: kw["color_mask"] = mask
    return q.make_image(image_factory=StyledPilImage, **kw).convert("RGB")

def logo_center(data="https://example.com"):
    base = plain(data, ecc=ERROR_CORRECT_H).resize((300,300))
    d = ImageDraw.Draw(base); s=70
    d.rectangle([150-s//2-8,150-s//2-8,150+s//2+8,150+s//2+8], fill="white")
    d.ellipse([150-s//2,150-s//2,150+s//2,150+s//2], fill="#e2231a")
    d.text((150,150),"logo",font=fnt(16),fill="white",anchor="mm")
    return base

def framed(data="https://example.com"):
    q = plain(data).resize((260,260))
    c = Image.new("RGB",(300,340),"#111"); d=ImageDraw.Draw(c)
    c.paste(q,(20,20)); d.rounded_rectangle([8,8,292,332],radius=16,outline="#111",width=1)
    d.rectangle([0,290,300,340],fill="#111"); d.text((150,315),"SCAN ME",font=fnt(24),fill="#fff",anchor="mm")
    return c

def wifi():
    return plain("WIFI:S:CafeGuest;T:WPA;P:latte1234;;")

def payment():
    q = plain("00020126...PIX/EMVCo-payload").resize((280,280))
    c = Image.new("RGB",(300,340),"#ffffff"); d=ImageDraw.Draw(c)
    d.rectangle([0,0,300,44],fill="#0a7d33"); d.text((150,22),"PAY",font=fnt(22),fill="#fff",anchor="mm")
    c.paste(q,(10,54)); return c

tiles = []
tiles.append((plain(), "1. Static (plain)", "fixed data, permanent, free"))
tiles.append((plain("https://qrl.example/d/abc","#0b3d91"), "2. Dynamic", "redirect + editable + tracked (Bitly, QR Tiger)"))
tiles.append((styled(drawer=RoundedModuleDrawer() if STYLED else None), "3. Branded/design", "rounded modules, custom eyes (QR Monkey, Canva)"))
tiles.append((styled(mask=RadialGradiantColorMask(back_color=(255,255,255), center_color=(11,87,208), edge_color=(120,20,160)) if STYLED else None,
                     drawer=CircleModuleDrawer() if STYLED else None), "4. Colored/gradient", "brand-colored artistic style"))
tiles.append((logo_center(), "5. Logo-in-center", "logo overlay at high ECC (the crowded 'logo QR')"))
tiles.append((framed(), "6. Framed / CTA", "'SCAN ME' call-to-action frame"))
tiles.append((plain("https://id.gs1.org/01/09520123456788","#111"), "7. GS1 Digital Link", "product data + web (retail 2D barcode)"))
tiles.append((payment(), "8. Payment", "EMVCo / PIX / UPI / Alipay"))
tiles.append((wifi(), "9. Wi-Fi / vCard", "encodes credentials/contact directly"))

# grid 3x3
cw, ch, pad = 340, 400, 10
cols = 3; rows = (len(tiles)+cols-1)//cols
sheet = Image.new("RGB",(cols*cw+pad, rows*ch+60),"white"); d=ImageDraw.Draw(sheet)
d.text((20,18),"Current-market QR categories (original illustrative examples, generated — not vendor artwork)",font=fnt(20),fill="#111")
for i,(im,title,desc) in enumerate(tiles):
    x=(i%cols)*cw+pad; y=(i//cols)*ch+50
    im2=im.resize((300,300)); sheet.paste(im2,(x+20,y+10))
    d.text((x+20,y+318),title,font=fnt(20),fill="#111")
    d.text((x+20,y+346),desc,font=fnt(15),fill="#666")
sheet.save(OUT+"/market_qr_examples.png")
print("STYLED available:", STYLED)
print("saved market_qr_examples.png with", len(tiles), "tiles")
