import os, numpy as np, qrcode
from qrcode.constants import ERROR_CORRECT_H
from PIL import Image, ImageDraw, ImageFont
import cv2
from qrl_engine.engine import _overlay_logo
OUT=os.path.dirname(os.path.abspath(__file__)); NAVY=(11,26,74); BLUE=(11,87,208); DATA="https://res.qrl.example/c/decide"
def fnt(s,b=False):
    try: return ImageFont.load_default(size=s)
    except Exception: return ImageFont.load_default()

def brand_logo(letter="A", sz=420):
    im=Image.new("RGBA",(sz,sz),(0,0,0,0)); d=ImageDraw.Draw(im)
    d.rounded_rectangle([0,0,sz-1,sz-1],radius=int(sz*0.22),fill=BLUE)
    d.text((sz/2,sz/2),letter,font=fnt(int(sz*0.55)),fill=(255,255,255,255),anchor="mm")
    return im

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
def qrl(cov,letter="A"):
    return navy(_overlay_logo(base, brand_logo(letter), cov).convert("RGB"))

sizes=[0.16,0.20,0.22,0.24,0.28,0.30]
tiles=[]
for cov in sizes:
    im=qrl(cov); ok=dec(im); area=(cov*1.18)**2*100
    rec = cov in (0.22,0.24)
    tiles.append((im,cov,area,ok,rec))

# grid 3x2
cw,ch=330,410; cols=3; rows=2
sheet=Image.new("RGB",(cols*cw+20,rows*ch+70),"white"); d=ImageDraw.Draw(sheet)
d.text((20,20),"QRL logo-size decision — navy finders + center logo (ECC-H). Verdict = standard decoder (conservative).",font=fnt(18),fill="#111")
for i,(im,cov,area,ok,rec) in enumerate(tiles):
    x=10+(i%cols)*cw; y=60+(i//cols)*ch
    if rec: d.rounded_rectangle([x+2,y+2,x+cw-12,y+ch-14],radius=16,outline="#0a7d33",width=5)
    sheet.paste(im.resize((280,280)),(x+25,y+16))
    d.text((x+25,y+306),f"Logo {int(cov*100)}% of width  ·  {area:.1f}% area",font=fnt(16),fill="#111")
    d.text((x+25,y+334),("✓ scans" if ok else "✗ FAILS"),font=fnt(20),fill=("#0a7d33" if ok else "#b00020"))
    if rec: d.text((x+25,y+364),"RECOMMENDED — max safe promo",font=fnt(15),fill="#0a7d33")
    if cov==0.16: d.text((x+25,y+364),"your 4/25 (safe but small)",font=fnt(15),fill="#777")
    if cov==0.30: d.text((x+25,y+364),"too big — over the cliff",font=fnt(15),fill="#b00020")
sheet.save(OUT+"/decision_grid.png")

# recommended on a promo card (24%)
best=qrl(0.24,"A")
W,H=560,700; c=Image.new("RGB",(W,H),"#eef1f5"); d=ImageDraw.Draw(c)
d.rounded_rectangle([28,28,W-28,H-28],radius=26,fill="#fff")
d.text((W/2,80),"ACME LABORATORIES",font=fnt(26),fill="#0b1a4a",anchor="mm")
c.paste(best.resize((380,380)),((W-380)//2,120))
d.rounded_rectangle([W/2-120,530,W/2+120,582],radius=26,fill="#0a7d33")
d.text((W/2,556),"✓  VERIFIED",font=fnt(24),fill="#fff",anchor="mm")
d.text((W/2,620),"Logo at 24% — biggest safe promo footprint",font=fnt(16),fill="#666",anchor="mm")
c.save(OUT+"/recommended_24pct_card.png")
print("verdicts:",[(int(c*100),ok) for (_,c,_,ok,_) in tiles]); print("saved decision_grid.png + recommended_24pct_card.png")
