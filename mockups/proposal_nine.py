"""Proposal sheet: QRL across 9 market sectors using ORIGINAL stand-in marks
(not real trademarks). Each is a real house-style QRL, decode-verified."""
import os, numpy as np
from PIL import Image, ImageDraw, ImageFont
from qrl_engine import generate_qrl, decode_image
OUT=os.path.dirname(os.path.abspath(__file__))
def fnt(s):
    try: return ImageFont.load_default(size=s)
    except Exception: return ImageFont.load_default()

def mark(letter, color, shape="square", sz=440):
    im=Image.new("RGBA",(sz,sz),(0,0,0,0)); d=ImageDraw.Draw(im); W=(255,255,255,255)
    if shape=="square": d.rounded_rectangle([0,0,sz-1,sz-1],radius=int(sz*0.22),fill=color)
    elif shape=="circle": d.ellipse([0,0,sz-1,sz-1],fill=color)
    elif shape=="shield":
        d.rounded_rectangle([sz*0.08,0,sz*0.92,sz*0.7],radius=int(sz*0.12),fill=color)
        d.polygon([(sz*0.08,sz*0.6),(sz*0.5,sz-1),(sz*0.92,sz*0.6)],fill=color)
    elif shape=="hex":
        cx,cy,r=sz/2,sz/2,sz*0.5
        pts=[(cx+r*np.cos(a),cy+r*np.sin(a)) for a in np.linspace(0,2*np.pi,7)[:-1]]
        d.polygon(pts,fill=color)
    d.text((sz/2,sz/2),letter,font=fnt(int(sz*0.5)),fill=W,anchor="mm")
    return im

# sector, letter, color, shape
SECTORS=[
 ("Tech","N",(63,81,181),"square"),
 ("Beverage","B",(211,47,47),"circle"),
 ("Sportswear","S",(20,20,20),"shield"),
 ("Bank","F",(27,94,32),"hex"),
 ("Airline","A",(2,136,209),"square"),
 ("Pharma","+",(0,150,136),"circle"),
 ("Coffee","C",(93,64,55),"circle"),
 ("Auto","M",(38,50,80),"hex"),
 ("Retail","R",(230,126,34),"square"),
]
tiles=[]
for i,(sec,letter,color,shape) in enumerate(SECTORS):
    url=f"https://res.qrl.example/c/sector{i:02d}"
    img,rep=generate_qrl(url, logo=mark(letter,color,shape))   # house style
    ok=decode_image(img)==url
    tiles.append((sec,img,rep.logo_coverage,ok))
    print(f"{sec:11} coverage={rep.logo_coverage} ecc={rep.ecc_level} scans={ok}")

cw,ch=360,410; cols=3; rows=3
sheet=Image.new("RGB",(cols*cw+40,rows*ch+110),"white"); d=ImageDraw.Draw(sheet)
d.text((30,26),"PROPOSAL — QRL across major market sectors",font=fnt(30),fill="#0b1a4a")
d.text((30,66),"House style: navy 3-finder signature + center logo (~28%), every code decode-verified.",font=fnt(17),fill="#555")
for i,(sec,img,cov,ok) in enumerate(tiles):
    x=20+(i%cols)*cw; y=110+(i//cols)*ch
    d.rounded_rectangle([x,y,x+cw-16,y+ch-16],radius=16,outline="#e3e6ec",width=2)
    sheet.paste(img.resize((300,300)),(x+30,y+16))
    d.text((x+30,y+326),sec,font=fnt(22),fill="#111")
    d.text((x+30,y+356),(f"logo {int(cov*100)}%  ·  ✓ scans" if ok else "✗ fails"),font=fnt(16),fill=("#0a7d33" if ok else "#b00020"))
d.text((30,rows*ch+92),"Illustrative original marks — not real trademarks. Real pitches use the brand's own supplied logo with permission.",font=fnt(14),fill="#999")
sheet.save(OUT+"/proposal_nine_sectors.png")
print("saved proposal_nine_sectors.png")
