import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sentinel import crypto_lab as lab, data, detect, network, risk  # noqa: E402

needs_models = pytest.mark.skipif(not (data.MODELS / "metrics.json").exists(),
                                  reason="run python -m sentinel.train first")


@pytest.mark.parametrize("vector,score", [
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8), ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8), ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5), ("AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4)])
def test_cvss_known_scores(vector, score):
    assert risk.cvss(vector) == score


def test_risk_maths():
    r = risk.quantitative(200_000, 25, 2)
    assert r == {"sle": 50_000, "ale": 100_000}
    c = risk.control_value(200_000, r["ale"], 25, 0.5, 15_000)
    assert c["ale_after"] == 25_000 and c["net"] == 60_000 and c["rosi"] == 400
    a = risk.amplification(100, 50, 10)
    assert a["attack_gbps"] == 5 and a["load_pct"] == 50 and a["mbps_to_saturate"] == 200


def test_textbook_crypto():
    r = lab.rsa_steps(61, 53, 17, 65)
    assert (r["n"], r["phi"], r["d"], r["cipher"], r["plain"]) == (3233, 3120, 2753, 2790, 65)
    d = lab.dh_steps(23, 5, 6, 15)
    assert (d["A"], d["B"], d["alice"], d["bob"], d["eve_secret"]) == (8, 19, 2, 2, 2)
    for bad in (lambda: lab.rsa_steps(60, 53, 17, 65), lambda: lab.rsa_steps(61, 53, 3, 65),
                lambda: lab.dh_steps(24, 5, 6, 15)):
        with pytest.raises(ValueError):
            bad()


def test_ecb_leaks_and_cbc_does_not():
    _, ecb, cbc = lab.ecb_cbc_images()
    assert ecb > 0.9 and cbc == 0


def test_sealed_report_round_trip_and_tampering():
    key, text = lab.new_keypair(), "incident ü 1"
    env = lab.seal(text, key)
    assert lab.unseal(env, key) == text
    obj = json.loads(env)
    for field in obj:
        first = "A" if obj[field][0] != "A" else "B"
        with pytest.raises(ValueError):
            lab.unseal(json.dumps({**obj, field: first + obj[field][1:]}), key)
    for junk in ("", "[]", "{}", env.replace("iv", "xx")):
        with pytest.raises(ValueError):
            lab.unseal(junk, key)
    with pytest.raises(ValueError):
        lab.unseal(env, lab.new_keypair())


def test_firewall_segmentation():
    assert network.check("Internet", "DMZ", 443)[0] == "ALLOW"
    assert network.check("Internet", "DMZ", 22)[0] == "DENY"
    assert all(network.check("Internet", z, 5432)[0] == "DENY" for z in network.ZONES[1:])
    assert network.check("DMZ", "Internal users", 3389)[0] == "DENY"
    assert network.check("Internal users", "Database", 5432)[0] == "DENY"


@needs_models
def test_passwords():
    assert lab.check_password("P@ssw0rd1!")["label"] == "Weak"
    assert lab.check_password("aaaaaaaaaaaaaaaaaa")["label"] == "Weak"
    assert lab.check_password("copper-lantern-orbit-mango")["label"] == "Very strong"
    h = lab.hash_password("x")
    assert h["scrypt_1"] != h["scrypt_2"]


@needs_models
@pytest.mark.parametrize("text,kind", [
    ("' OR '1'='1", "sqli"), ("1; DROP TABLE users", "sqli"), ("<script>alert(1)</script>", "xss"),
    ("%3Csvg%20onload%3Dalert(1)%3E", "xss"), ("../../etc/passwd", "other_injection"),
    ("O'Brien", "benign"), ("12 Main Street, Apt #4", "benign"), ("7871310000000000", "benign"),
    ("Please select a date from the calendar", "benign")])
def test_web_scanner(text, kind):
    assert detect.scan_web(text)["kind"] == kind


@needs_models
def test_email_and_simulation():
    bad = "Your account is suspended. Verify your password immediately at http://x.example or it will be closed."
    assert detect.scan_email(bad)["kind"] == "phishing"
    assert detect.scan_email("Hey, are you coming to class today? The professor said the quiz is on Thursday.")["kind"] == "benign"
    events = detect.simulate(30, seed=1)
    assert len(events) == 30
    for result, _ in events:
        if result["kind"] != "benign":
            assert detect.to_incident(result, 1)["cvss"] > 0
