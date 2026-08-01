import os, numpy as np, qrcode
from qrcode.constants import ERROR_CORRECT_H
from PIL import Image, ImageDraw, ImageFont
import cv2
OUT=os.path.dirname(os.path.abspath(__file__)); NAVY=(11,26,74); DATA="https://res.qrl.example/c/finder01"
def fnt(s):
    try: return ImageFont.load_default(size=s)
    except Exception: return ImageFont.load_default()
def make(box=12,border=4):
    q=qrcode.QRCode(error_correction=ERROR_CORRECT_H,box_size=box,border=border); q.add_data(DATA); q.make(fit=True)
    return q.make_image(fill_color="black",back_color="white").convert("RGB"), q.modules_count, box, border
def boxes(n,box,border):
    px=lambda m:(border+m)*box
    return [(px(0),px(0),px(7),px(7)),(px(n-7),px(0),px(n),px(7)),(px(0),px(n-7),px(7),px(n))]
def recolor(img,n,box,border,color=NAVY):
    arr=np.array(img)
    for (x0,y0,x1,y1) in boxes(n,box,border):
        reg=arr[y0:y1,x0:x1]; dark=reg[:,:,0]<128; reg[dark]=color; arr[y0:y1,x0:x1]=reg
    return Image.fromarray(arr)
def overround(img,n,box,border,color=NAVY):
    out=recolor(img,n,box,border,color); d=ImageDraw.Draw(out)
    for (x0,y0,x1,y1) in boxes(n,box,border):
        d.ellipse([x0,y0,x1-1,y1-1],outline=color,width=box)  # aggressive reshape
    return out
def decode(im):
    g=cv2.cvtColor(np.array(im),cv2.COLOR_RGB2GRAY); data,_,_=cv2.QRCodeDetector().detectAndDecode(g); return data or None

std,n,box,border=make()
rec=recolor(std.copy(),n,box,border)          # SAFE: recolor only
bad=overround(std.copy(),n,box,border)        # UNSAFE: reshape
res=[("Standard\n(black finders)",std),("QRL signature\n(navy recolor) — SAFE",rec),("Over-reshaped\n— BREAKS scanning",bad)]
verdict={}
for t,im in res: verdict[t]=(decode(im)==DATA)
print("standard:",verdict[res[0][0]],"| recolor:",verdict[res[1][0]],"| overshaped:",verdict[res[2][0]])

W=360*3+80; sheet=Image.new("RGB",(W,440),"white"); d=ImageDraw.Draw(sheet)
for i,(t,im) in enumerate(res):
    x=20+i*(360+20); sheet.paste(im.resize((340,340)),(x,20))
    ok=verdict[t]; d.text((x,366),t.replace("\n"," "),font=fnt(15),fill="#111")
    d.text((x,398),("✓ scans" if ok else "✗ does NOT scan"),font=fnt(18),fill=("#0a7d33" if ok else "#b00020"))
sheet.save(OUT+"/finder_lesson.png"); print("saved finder_lesson.png")
