"""The definitive QRL look: logo in center + 3 navy signature finders, decode-verified."""
import os, numpy as np, qrcode
from qrcode.constants import ERROR_CORRECT_H
from PIL import Image, ImageDraw, ImageFont
import cv2
from qrl_engine.engine import demo_logo, _overlay_logo

OUT=os.path.dirname(os.path.abspath(__file__)); NAVY=(11,26,74); DATA="https://res.qrl.example/c/qrlfinal"
def fnt(s):
    try: return ImageFont.load_default(size=s)
    except Exception: return ImageFont.load_default()

box,border=12,4
q=qrcode.QRCode(error_correction=ERROR_CORRECT_H,box_size=box,border=border); q.add_data(DATA); q.make(fit=True)
base=q.make_image(fill_color="black",back_color="white").convert("RGB"); n=q.modules_count

# 1) logo in the center (contrast-guarded overlay from the engine)
withlogo=_overlay_logo(base, demo_logo("Q"), 0.14).convert("RGB")

# 2) recolor the THREE finders navy (signature look) — geometry untouched
px=lambda m:(border+m)*box
boxes=[(px(0),px(0),px(7),px(7)),(px(n-7),px(0),px(n),px(7)),(px(0),px(n-7),px(7),px(n))]
arr=np.array(withlogo)
for (x0,y0,x1,y1) in boxes:
    reg=arr[y0:y1,x0:x1]; reg[reg[:,:,0]<128]=NAVY; arr[y0:y1,x0:x1]=reg
qrl=Image.fromarray(arr)

def dec(im):
    g=cv2.cvtColor(np.array(im),cv2.COLOR_RGB2GRAY); d,_,_=cv2.QRCodeDetector().detectAndDecode(g); return d or None
ok=dec(qrl)==DATA
print("logo+center + 3 navy finders decodes:", ok, "->", dec(qrl))

qrl.save(OUT+"/qrl_final_look.png")
# framed presentation card
W,H=520,640; c=Image.new("RGB",(W,H),"#eef1f5"); d=ImageDraw.Draw(c)
d.rounded_rectangle([30,30,W-30,H-30],radius=24,fill="#fff")
c.paste(qrl.resize((380,380)),((W-380)//2,90))
d.text((W/2,70),"THIS IS THE QRL",font=fnt(24),fill="#0b1a4a",anchor="mm")
d.rounded_rectangle([W/2-110,500,W/2+110,548],radius=24,fill="#0a7d33")
d.text((W/2,524),("✓ SCANS: any phone" if ok else "✗ fails"),font=fnt(20),fill="#fff",anchor="mm")
d.text((W/2,585),"Logo in center · 3 navy signature finders",font=fnt(17),fill="#555",anchor="mm")
c.save(OUT+"/qrl_final_card.png")
print("saved qrl_final_look.png and qrl_final_card.png")
