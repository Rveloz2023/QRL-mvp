"""Render 3 QRL design directions using the real engine, for review."""
import os
from PIL import Image, ImageDraw, ImageFont
from qrl_engine import generate_qrl
from qrl_engine.engine import demo_logo

OUT = os.path.dirname(os.path.abspath(__file__))

def font(sz, bold=False):
    try: return ImageFont.load_default(size=sz)
    except Exception: return ImageFont.load_default()

def qrl_img(payload, letter, cov=0.14):
    img, rep = generate_qrl(payload, logo=demo_logo(letter), target_coverage=cov)
    return img.convert("RGB"), rep

def rounded(draw, box, r, fill):
    draw.rounded_rectangle(box, radius=r, fill=fill)

# ---------- Direction A: "Verified Badge" (identity / authenticate) ----------
def direction_a():
    W,H = 620,760
    c = Image.new("RGB",(W,H),"#eef1f5"); d = ImageDraw.Draw(c)
    rounded(d,(40,40,W-40,H-40),28,"#ffffff")
    q,_ = qrl_img("https://res.qrl.example/c/badge01","A")
    q = q.resize((380,380)); c.paste(q,((W-380)//2,130))
    d.text((W/2,90),"ACME LABORATORIES",font=font(30),fill="#111",anchor="mm")
    # verified pill
    rounded(d,(W/2-120,540,W/2+120,592),26,"#0a7d33")
    d.text((W/2,566),"✓  VERIFIED",font=font(26),fill="#fff",anchor="mm")
    d.text((W/2,640),"Trusted tier · scan to confirm identity",font=font(20),fill="#666",anchor="mm")
    d.text((W/2,690),"QRL",font=font(22),fill="#0b57d0",anchor="mm")
    c.save(OUT+"/direction_A_verified_badge.png")

# ---------- Direction B: "Event Pass" (access / authorize) ----------
def direction_b():
    W,H = 620,760
    c = Image.new("RGB",(W,H),"#0b1020"); d = ImageDraw.Draw(c)
    d.text((W/2,80),"BRAVO ARENA",font=font(34),fill="#fff",anchor="mm")
    d.text((W/2,124),"ADMIT ONE · SEC 104 ROW F",font=font(20),fill="#9fb0d0",anchor="mm")
    rounded(d,(120,180,W-120,560),24,"#ffffff")
    q,_ = qrl_img("https://res.qrl.example/c/pass01","B")
    q = q.resize((320,320)); c.paste(q,((W-320)//2,210))
    rounded(d,(W/2-150,600,W/2+150,652),26,"#1a7f37")
    d.text((W/2,626),"SCAN TO ENTER",font=font(24),fill="#fff",anchor="mm")
    d.text((W/2,700),"QRL · authorized entry credential (revocable)",font=font(18),fill="#9fb0d0",anchor="mm")
    c.save(OUT+"/direction_B_event_pass.png")

# ---------- Direction C: "Cyber Seal" (digital / verify) ----------
def direction_c():
    W,H = 620,760
    c = Image.new("RGB",(W,H),"#f7f7fb"); d = ImageDraw.Draw(c)
    d.text((W/2,70),"On your website, email & profile",font=font(22),fill="#666",anchor="mm")
    # seal card
    rounded(d,(90,130,W-90,470),22,"#ffffff")
    q,_ = qrl_img("https://res.qrl.example/c/seal01","C")
    q = q.resize((240,240)); c.paste(q,(130,190))
    d.text((400,230),"Verified by",font=font(22),fill="#666",anchor="lm")
    d.text((400,270),"QRL",font=font(48),fill="#0b57d0",anchor="lm")
    rounded(d,(400,320,560,364),22,"#0a7d33")
    d.text((480,342),"✓ GENUINE",font=font(20),fill="#fff",anchor="mm")
    d.text((W/2,520),"Same mark verifies you in the street and online.",font=font(20),fill="#333",anchor="mm")
    d.text((W/2,560),"Click or scan → live proof + revocation status.",font=font(18),fill="#777",anchor="mm")
    c.save(OUT+"/direction_C_cyber_seal.png")

direction_a(); direction_b(); direction_c()
# contact sheet
sheet = Image.new("RGB",(620*3+80,760+40),"#ffffff")
for i,name in enumerate(["direction_A_verified_badge","direction_B_event_pass","direction_C_cyber_seal"]):
    im = Image.open(OUT+f"/{name}.png"); sheet.paste(im,(20+i*(620+20),20))
sheet.save(OUT+"/all_three_directions.png")
print("rendered:", os.listdir(OUT))
