"""Find the max logo size that still decodes (navy finders + center logo, ECC-H).
Reports logo size as % of QR WIDTH and as % of QR AREA occluded. cv2 is a
CONSERVATIVE proxy — real phone scanners tolerate more, so passing cv2 is a safe floor."""
import os, numpy as np, qrcode
from qrcode.constants import ERROR_CORRECT_H
from PIL import Image, ImageDraw, ImageFont
import cv2
from qrl_engine.engine import demo_logo, _overlay_logo
OUT=os.path.dirname(os.path.abspath(__file__)); NAVY=(11,26,74); DATA="https://res.qrl.example/c/sizetest"
def fnt(s):
    try: return ImageFont.load_default(size=s)
    except Exception: return ImageFont.load_default()

box,border=12,4
q=qrcode.QRCode(error_correction=ERROR_CORRECT_H,box_size=box,border=border); q.add_data(DATA); q.make(fit=True)
base=q.make_image(fill_color="black",back_color="white").convert("RGB"); n=q.modules_count
px=lambda m:(border+m)*box
FB=[(px(0),px(0),px(7),px(7)),(px(n-7),px(0),px(n),px(7)),(px(0),px(n-7),px(7),px(n))]

def navy(img):
    a=np.array(img)
    for (x0,y0,x1,y1) in FB:
        r=a[y0:y1,x0:x1]; r[r[:,:,0]<128]=NAVY; a[y0:y1,x0:x1]=r
    return Image.fromarray(a)
def dec(im):
    g=cv2.cvtColor(np.array(im),cv2.COLOR_RGB2GRAY); d,_,_=cv2.QRCodeDetector().detectAndDecode(g); return d==DATA

print(f"{'width%':>7} {'area%':>7}  decodes")
results=[]; samples=[]
for cov in [c/100 for c in range(10,42,2)]:
    im=navy(_overlay_logo(base, demo_logo("Q"), cov).convert("RGB"))
    ok=dec(im); occ_w=cov*1.18; area=(occ_w**2)*100
    results.append((cov, round(occ_w*100,1), round(area,1), ok))
    print(f"{cov*100:6.0f}% {area:6.1f}%   {'YES' if ok else 'no'}")
    if round(cov,2) in (0.16,0.24,0.30,0.36): samples.append((f"{int(cov*100)}% width",im,ok))
maxok=max((c for c,_,_,ok in results if ok), default=0)
print(f"\nMax decodable (cv2 conservative): {maxok*100:.0f}% of width "
      f"= {(maxok*1.18)**2*100:.1f}% of area occluded")
print(f"Your 4/25 (=16% width) decodes: {[ok for c,_,_,ok in results if round(c,2)==0.16][0]}")

# montage of the sample sizes
cells=len(samples); cw=300
sheet=Image.new('RGB',(cw*cells+20,cw+70),'white'); d=ImageDraw.Draw(sheet)
for i,(lab,im,ok) in enumerate(samples):
    x=10+i*cw; sheet.paste(im.resize((cw-20,cw-20)),(x,10))
    d.text((x,cw),lab,font=fnt(18),fill='#111')
    d.text((x,cw+28),('✓ scans' if ok else '✗ fails'),font=fnt(18),fill=('#0a7d33' if ok else '#b00020'))
sheet.save(OUT+'/logo_size_sweep.png'); print('saved logo_size_sweep.png')
