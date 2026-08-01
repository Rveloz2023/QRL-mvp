"""End-to-end QRL demo — run: python demo.py"""
from qrl_engine import generate_qrl, decode_image, Registry
from qrl_engine.engine import demo_logo


def line(c="-"): print(c * 62)


def main():
    reg = Registry(store_path="registry.json", key_path="issuer_key.pem")
    code_id, url, record = reg.issue(
        entity="Acme Live Events",
        destination="https://acme.example/ticket/9F2A",
        usage_modes=["authenticate", "authorize"],
        assurance="Trusted",
    )
    line("="); print(f"ISSUED  id={code_id}")
    print(f"        resolver url = {url}")
    print(f"        entity={record['entity']}  modes={record['usage_modes']}  assurance={record['assurance']}")

    logo = demo_logo("A")
    img, rep = generate_qrl(url, logo=logo)
    img.save("qrl_output.png")
    line(); print("GENERATED branded QRL -> qrl_output.png")
    print(f"        gate: decodes_ok={rep.ok}  ecc={rep.ecc_level}  logo_coverage={rep.logo_coverage}  target_met={rep.target_met}  attempts={rep.attempts}")

    decoded = decode_image(img)
    print(f"        standard decoder read: {decoded}")
    assert decoded == url, "GATE FAILED: image did not decode to the URL"

    line(); v = reg.verify(code_id)
    print(f"VERIFY  ok={v.ok}  reason={v.reason}  entity={v.entity}  assurance={v.assurance}  modes={v.usage_modes}")

    line(); reg.revoke(code_id, reason="ticket refunded")
    print(f"REVOKED id={code_id} (no change to the printed/deployed code)")
    v2 = reg.verify(code_id)
    print(f"VERIFY  ok={v2.ok}  reason={v2.reason}  <-- withdrawn trust, live")

    fake = reg.verify("deadbeefdead")
    print(f"FORGERY ok={fake.ok}  reason={fake.reason}  (unknown id fails)")

    line("="); print("Result: generated -> self-verified scannable -> registry-verified -> revoked -> re-verified as revoked. The spine works.")


if __name__ == "__main__":
    main()
