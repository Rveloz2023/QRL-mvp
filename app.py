"""QRL service: KYC-gated issuance + resolver + verification page + dashboard."""
import os, io, time
from flask import Flask, request, jsonify, send_file, abort, Response, redirect, render_template
from qrl_engine import Registry, generate_qrl
from qrl_engine.engine import demo_logo
from PIL import Image
from qrl_engine.analytics import ScanLog
from qrl_engine import kyc

BASE_URL = os.environ.get("BASE_URL", "http://127.0.0.1:8000")
app = Flask(__name__)
reg = Registry(store_path="registry.json", key_path="issuer_key.pem")
log = ScanLog(path="scans.json")
verifier = kyc.get_verifier()
_images = {}


def _png(img):
    b = io.BytesIO(); img.save(b, format="PNG"); return b.getvalue()


def _ago(ts):
    if not ts: return "never"
    s = int(time.time()) - ts
    return f"{s}s ago" if s < 60 else (f"{s//60}m ago" if s < 3600 else f"{s//3600}h ago")


# ---------- KYC: two-step registrant verification ----------
@app.post("/register/start")
def register_start():
    d = request.get_json(force=True)
    out = verifier.start(d["contact"])
    return jsonify({"challenge_id": out["challenge_id"],
                    "method": verifier.method,
                    **({"demo_code": out["demo_code"]} if "demo_code" in out else {})})


@app.post("/register/verify")
def register_verify():
    d = request.get_json(force=True)
    contact = verifier.check(d["challenge_id"], d["code"])
    if not contact:
        return jsonify({"ok": False, "error": "verification failed"}), 401
    proof = kyc.issue_proof(contact, verifier.method)
    return jsonify({"ok": True, "kyc_proof": proof, "verified_contact": kyc.mask(contact)})


# ---------- issuance (GATED) ----------
@app.post("/issue")
def issue():
    d = request.get_json(force=True)
    proof = kyc.verify_proof(d.get("kyc_proof", ""))
    if not proof:
        return jsonify({"error": "KYC required: obtain a kyc_proof via /register/start + /register/verify"}), 403
    verified = {"contact": kyc.mask(proof["c"]), "method": proof["m"], "at": int(time.time())}
    code_id, _, record = reg.issue(d["entity"], d.get("destination", ""),
                                   d.get("usage_modes", ["verify"]), d.get("assurance", "Authentic"),
                                   verified=verified)
    url = f"{BASE_URL}/c/{code_id}"
    img, rep = generate_qrl(url, logo=demo_logo(d["entity"][:1].upper()))
    _images[code_id] = _png(img)
    return jsonify({"id": code_id, "resolver_url": url, "image_url": f"{BASE_URL}/qr/{code_id}.png",
                    "verified": verified,
                    "gate": {"decodes_ok": rep.ok, "ecc": rep.ecc_level,
                             "logo_coverage": rep.logo_coverage, "target_met": rep.target_met}})


@app.get("/qr/<code_id>.png")
def qr_png(code_id):
    if code_id not in _images: abort(404)
    return send_file(io.BytesIO(_images[code_id]), mimetype="image/png")


@app.get("/api/verify/<code_id>")
def api_verify(code_id):
    return jsonify(reg.verify(code_id).__dict__)


@app.post("/api/revoke/<code_id>")
def api_revoke(code_id):
    return jsonify({"revoked": reg.revoke(code_id, request.args.get("reason", "revoked"))})


@app.post("/dash/revoke/<code_id>")
def dash_revoke(code_id):
    reg.revoke(code_id, "revoked via dashboard"); return redirect("/dashboard")


@app.get("/api/stats")
def api_stats():
    return jsonify(log.stats())


@app.get("/")
def intake():
    return render_template("intake.html")


@app.post("/issue_form")
def issue_form():
    proof = kyc.verify_proof(request.form.get("kyc_proof", ""))
    if not proof:
        return jsonify({"error": "Identity verification required before issuing."}), 403
    entity = request.form.get("entity", "").strip()
    if not entity:
        return jsonify({"error": "Entity name required."}), 400
    modes = [m for m in request.form.get("usage_modes", "verify").split(",") if m] or ["verify"]
    assurance = request.form.get("assurance", "Authentic")
    dest = request.form.get("destination", "")
    verified = {"contact": kyc.mask(proof["c"]), "method": proof["m"], "at": int(time.time())}
    code_id, _, record = reg.issue(entity, dest, modes, assurance, verified=verified)
    url = f"{BASE_URL}/c/{code_id}"
    # use uploaded logo if provided, else a placeholder mark
    f = request.files.get("logo")
    try:
        logo = Image.open(f.stream).convert("RGBA") if f and f.filename else demo_logo(entity[:1].upper())
    except Exception:
        logo = demo_logo(entity[:1].upper())
    img, rep = generate_qrl(url, logo=logo)
    _images[code_id] = _png(img)
    return jsonify({"id": code_id, "resolver_url": url, "image_url": f"{BASE_URL}/qr/{code_id}.png",
                    "gate": {"ecc": rep.ecc_level, "logo_coverage": rep.logo_coverage, "target_met": rep.target_met}})


@app.get("/c/<code_id>")
def resolve(code_id):
    v = reg.verify(code_id)
    log.log(code_id, request.headers.get("User-Agent", ""), request.remote_addr or "", v.reason)
    rec = reg._store.get(code_id) or {}
    vinfo = rec.get("verified") or None
    if v.reason == "unknown":
        return Response(_page("Unknown code", "#b00020", "This code is not registered. Do not trust it.",
                              None, None, None, None), mimetype="text/html", status=404)
    if not v.ok:
        return Response(_page(f"NOT valid ({v.reason})", "#b00020",
                              "This credential is not currently valid. Trust withdrawn.",
                              v.entity, None, v.status, vinfo), mimetype="text/html")
    return Response(_page("Verified", "#0a7d33", "This is a genuine, registry-verified credential.",
                          v.entity, v.assurance, "; ".join(v.usage_modes), vinfo), mimetype="text/html")


def _page(headline, color, sub, entity, assurance, detail, vinfo):
    rows = ""
    if entity:    rows += f"<tr><td>Entity</td><td><b>{entity}</b></td></tr>"
    if assurance: rows += f"<tr><td>Assurance</td><td>{assurance}</td></tr>"
    if detail:    rows += f"<tr><td>Detail</td><td>{detail}</td></tr>"
    if vinfo:     rows += f"<tr><td>Registrant verified</td><td>{vinfo['contact']} &middot; {vinfo['method']}</td></tr>"
    icon = "✓" if color == "#0a7d33" else "⚠"
    return f"""<!doctype html><meta name=viewport content="width=device-width,initial-scale=1">
<title>QRL verification</title><body style="font-family:system-ui;margin:0;background:#f4f5f7">
<div style="max-width:420px;margin:0 auto;padding:24px">
<div style="background:{color};color:#fff;border-radius:16px;padding:22px 20px;text-align:center">
<div style="font-size:40px;line-height:1">{icon}</div>
<div style="font-size:22px;font-weight:700;margin-top:6px">{headline}</div>
<div style="opacity:.9;margin-top:6px;font-size:14px">{sub}</div></div>
<table style="width:100%;margin-top:18px;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden">
<style>td{{padding:12px 14px;border-bottom:1px solid #eee;font-size:14px}}td:first-child{{color:#666;width:42%}}</style>
{rows}</table>
<p style="color:#999;font-size:12px;text-align:center;margin-top:16px">QRL &middot; verifiable identity credential (demo)</p>
</div></body>"""


@app.get("/dashboard")
def dashboard():
    stats = log.stats()["by_code"]; rows = ""
    for cid, rec in reg._store.items():
        st = rec["status"]; color = "#0a7d33" if st == "active" else "#b00020"
        s = stats.get(cid, {"scans": 0, "last": 0, "mobile": 0})
        vinfo = rec.get("verified")
        vcell = f"{vinfo['contact']}<br><span style='color:#999;font-size:12px'>{vinfo['method']}</span>" if vinfo else "<span style='color:#b00020'>unverified</span>"
        btn = (f"<form method=post action='/dash/revoke/{cid}' style='margin:0'><button style='background:#b00020;color:#fff;border:0;border-radius:6px;padding:6px 10px;cursor:pointer'>Revoke</button></form>" if st == "active" else "<span style='color:#999'>—</span>")
        rows += (f"<tr><td><b>{rec['entity']}</b><br><span style='color:#999;font-size:12px'>{cid}</span></td>"
                 f"<td><span style='color:{color};font-weight:600'>{st}</span></td>"
                 f"<td>{rec['assurance']}</td><td>{vcell}</td>"
                 f"<td style='text-align:center'><b>{s['scans']}</b><br><span style='color:#999;font-size:12px'>{s['mobile']} mobile</span></td>"
                 f"<td>{_ago(s['last'])}</td><td>{btn}</td></tr>")
    total = log.stats()["total_scans"]
    return f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>QRL &middot; Issuer dashboard</title><body style="font-family:system-ui;background:#f4f5f7;margin:0">
<div style="max-width:960px;margin:0 auto;padding:28px">
<h2 style="margin:0 0 4px">QRL &middot; Issuer dashboard</h2>
<p style="color:#666;margin:0 0 20px">{len(reg._store)} credentials &middot; {total} total scans &middot; issuance is KYC-gated</p>
<table style="width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08)">
<thead><tr style="background:#fafafa;text-align:left">
<th style="padding:12px 14px">Entity</th><th style="padding:12px 14px">Status</th><th style="padding:12px 14px">Assurance</th>
<th style="padding:12px 14px">Registrant</th><th style="padding:12px 14px;text-align:center">Scans</th>
<th style="padding:12px 14px">Last scan</th><th style="padding:12px 14px"></th></tr></thead>
<style>td{{padding:12px 14px;border-top:1px solid #eee;font-size:14px;vertical-align:top}}</style>
<tbody>{rows}</tbody></table>
<p style="color:#999;font-size:12px;margin-top:16px">Every credential is minted by a KYC-verified registrant; scan counts answer &ldquo;do people verify?&rdquo;; Revoke withdraws trust instantly.</p>
</div></body>"""


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000)
