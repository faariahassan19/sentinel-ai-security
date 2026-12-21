"""CVSS v3.1 base score, SLE / ARO / ALE, cost-benefit and DDoS amplification."""
import math

CVSS_OPTIONS = {
    "AV": ("Attack vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    "AC": ("Attack complexity", {"L": "Low", "H": "High"}),
    "PR": ("Privileges required", {"N": "None", "L": "Low", "H": "High"}),
    "UI": ("User interaction", {"N": "None", "R": "Required"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
    "C": ("Confidentiality", {"N": "None", "L": "Low", "H": "High"}),
    "I": ("Integrity", {"N": "None", "L": "Low", "H": "High"}),
    "A": ("Availability", {"N": "None", "L": "Low", "H": "High"}),
}
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _roundup(x):
    """The rounding rule from Appendix A of the CVSS v3.1 specification."""
    n = round(x * 100000)
    return n / 100000 if n % 10000 == 0 else (math.floor(n / 10000) + 1) / 10


def severity(score):
    if score == 0:
        return "None"
    return "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical"


def cvss(vector):
    """Score a vector such as 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'."""
    m = dict(part.split(":") for part in vector.removeprefix("CVSS:3.1/").split("/"))
    if set(m) != set(CVSS_OPTIONS) or any(v not in CVSS_OPTIONS[k][1] for k, v in m.items()):
        raise ValueError(f"not a complete CVSS 3.1 base vector: {vector}")
    changed = m["S"] == "C"
    iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploit = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * _PR[m["S"]][m["PR"]] * _UI[m["UI"]]
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if changed else 1) * (impact + exploit), 10))


def quantitative(asset_value, exposure_pct, aro):
    """SLE = asset value x exposure factor.  ALE = SLE x ARO."""
    if asset_value < 0 or aro < 0 or not 0 <= exposure_pct <= 100:
        raise ValueError("Values cannot be negative, and exposure must be 0 to 100%.")
    sle = asset_value * exposure_pct / 100
    return {"sle": sle, "ale": sle * aro}


def control_value(asset_value, ale_before, exposure_after, aro_after, annual_cost):
    """Value of a safeguard = ALE before - ALE after - its yearly cost."""
    after = quantitative(asset_value, exposure_after, aro_after)["ale"]
    net = ale_before - after - annual_cost
    return {"ale_after": after, "net": net, "rosi": net / annual_cost * 100 if annual_cost > 0 else None}


# Bandwidth amplification factors from US-CERT alert TA14-017A (upper value where a range is given).
AMPLIFIERS = {"DNS": 54, "NTP (monlist)": 556.9, "SNMPv2": 6.3, "SSDP": 30.8, "CharGEN": 358.8,
              "CLDAP": 70, "Memcached": 51000}


def amplification(attacker_mbps, factor, victim_gbps):
    if attacker_mbps < 0 or factor <= 0 or victim_gbps <= 0:
        raise ValueError("Factor and link size must be above zero.")
    gbps = attacker_mbps * factor / 1000
    return {"attack_gbps": gbps, "load_pct": gbps / victim_gbps * 100,
            "mbps_to_saturate": victim_gbps * 1000 / factor}
