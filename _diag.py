import sys; sys.path.insert(0, '.')
from PIL import Image, ImageDraw, ImageFont
from qrl_engine.engine import generate_qrl, HOUSE_COVERAGE, HOUSE_FINDERS
from qrl_engine.engine import demo_logo as new_demo_logo

def old_demo_logo(letter='Q', size=420):
    im = Image.new('RGBA', (size, size), (0,0,0,0)); d = ImageDraw.Draw(im)
    d.rounded_rectangle([0,0,size-1,size-1], radius=int(size*0.22), fill=(11,87,208,255))
    f = ImageFont.load_default(size=int(size*0.55))
    d.text((size/2, size/2), letter, fill=(255,255,255,255), anchor='mm', font=f)
    return im

long_payload = 'https://res.qrl.example/c/' + 'y'*150

for name, logo in [('OLD', old_demo_logo('Q')), ('NEW', new_demo_logo('Q'))]:
    img, rep = generate_qrl(long_payload, logo=logo, target_coverage=HOUSE_COVERAGE, brand_finders=HOUSE_FINDERS)
    print(name, 'coverage=', rep.logo_coverage, 'target_met=', rep.target_met, 'ecc=', rep.ecc_level, 'attempts=', rep.attempts, flush=True)
