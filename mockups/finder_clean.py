import os, numpy as np, qrcode
from qrcode.constants import ERROR_CORRECT_H
from PIL import Image, ImageDraw, ImageFont
import cv2
OUT=os.path.dirname(os.path.abspath(__file__)); NAVY=(11,26,74); DATA="https://res.qrl.example/c/finder01"
def fnt(s):
    try: return ImageFont.load_default(size=s)
    except Exception: return ImageFont.load_default()
q=qrcode.QRCode(error_correction=ERROR_CORRECT_H,box_size=12,border=4); q.add_data(DATA); q.make(fit=True)
std=q.make_image(fill_color="black",back_color="white").convert("RGB"); n,box,border=q.modules_count,12,4
px=lambda m:(border+m)*box
boxes=[(px(0),px(0),px(7),px(7)),(px(n-7),px(0),px(n),px(7)),(px(0),px(n-7),px(7),px(n))]
arr=np.array(std.copy())
for (x0,y0,x1,y1) in boxes:
    reg=arr[y0:y1,x0:x1]; reg[reg[:,:,0]<128]=NAVY; arr[y0:y1,x0:x1]=reg
rec=Image.fromarray(arr)
def dec(im):
    g=cv2.cvtColor(np.array(im),cv2.COLOR_RGB2GRAY); d,_,_=cv2.QRCodeDetector().detectAndDecode(g); return d or None
v1,v2=dec(std)==DATA, dec(rec)==DATA
W=360*2+60; sheet=Image.new("RGB",(W,430),"white"); d=ImageDraw.Draw(sheet)
for i,(im,t,ok) in enumerate([(std,"Standard QR",v1),(rec,"QRL signature (navy finders)",v2)]):
    x=20+i*(360+20); sheet.paste(im.resize((340,340)),(x,20))
    d.text((x,366),t,font=fnt(18),fill="#111")
    d.text((x,396),("✓ scans with any phone" if ok else "✗ fails"),font=fnt(17),fill=("#0a7d33" if ok else "#b00020"))
sheet.save(OUT+"/finder_signature_clean.png")
print("standard:",v1,"| recolored signature:",v2,"| saved finder_signature_clean.png")
