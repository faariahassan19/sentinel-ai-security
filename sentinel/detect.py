"""Use the trained models, explain each decision and turn alerts into incidents."""
import re
from datetime import datetime, timezone
from functools import lru_cache

import joblib
import numpy as np
import pandas as pd

from . import data, risk
from .train import net_predict

# Vectors describe the TYPICAL weakness behind each alert. CVSS rates vulnerabilities, not events,
# so the phishing, probe and intrusion vectors are illustrative and meant for ranking only.
THREATS = {
    "sqli": ("SQL injection", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Confidentiality",
             "Use parameterised queries and give the web app a low-privilege database account."),
    "xss": ("Cross-site scripting", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "Integrity",
            "Encode output, validate input and set a Content-Security-Policy."),
    "other_injection": ("Command injection / path traversal", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "Integrity", "Never pass user input to a shell or file path. Use an allow-list."),
    "phishing": ("Phishing or spam email", "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N", "Confidentiality",
                 "Quarantine the email, reset exposed passwords, turn on MFA and brief the user."),
    "dos": ("Denial of service", "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "Availability",
            "Rate-limit the source, enable SYN cookies and send traffic through DDoS scrubbing."),
    "probe": ("Port scan / probe", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "Confidentiality",
              "Block the scanner and close ports that do not need to be open."),
    "r2l": ("Remote break-in attempt", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "Confidentiality",
            "Lock the account, require MFA and review recent logins."),
    "u2r": ("Privilege escalation", "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "Integrity",
            "Isolate the host, patch it and rotate administrator credentials."),
}

# Signatures catch well-known patterns; the AI catches variations of them. Real firewalls use both.
SIGNATURES = [
    ("sqli", "stacked SQL command", r";\s*(drop|delete|insert|update|alter|truncate|exec)\b"),
    ("sqli", "UNION SELECT", r"\bunion\s+(all\s+)?select\b"),
    ("sqli", "always-true condition", r"['\"]\s*or\s+['\"]?(\w+)['\"]?\s*=\s*['\"]?\1"),
    ("xss", "script tag", r"<\s*script\b"),
    ("xss", "event handler inside a tag", r"<[^>]+\bon\w+\s*="),
    ("other_injection", "path traversal", r"(\.\./){2,}|/etc/passwd"),
]


@lru_cache(maxsize=None)
def load(name):
    return joblib.load(data.MODELS / f"{name}.joblib")


def log_odds(p):
    """Spread out values near 0 and 1, so 0.990 to 0.999 counts as the real change it is."""
    p = np.clip(p, 1e-9, 1 - 1e-9)
    return np.log(p / (1 - p))


def explain(tokens, score, limit=80):
    """Remove one word at a time; how far the score falls is how much that word mattered."""
    if not tokens:
        return []
    head = tokens[:limit]
    base = score([" ".join(tokens)])[0]
    drops = base - score([" ".join(tokens[:i] + tokens[i + 1:]) for i in range(len(head))])
    return sorted(((t, float(d)) for t, d in zip(head, drops) if d > 0.05), key=lambda x: -x[1])[:6]


def scan_web(text, why=True):
    clean = data.normalise_web(text)
    if not clean:
        raise ValueError("Type something to scan.")
    model = load("web")
    classes = list(model.classes_)
    proba = model.predict_proba([clean])[0]
    ai = classes[proba.argmax()]
    hit = next(((k, name) for k, name, rx in SIGNATURES if re.search(rx, clean)), None)
    kind = ai if ai != "benign" else hit[0] if hit else "benign"
    reasons = []
    if why and ai != "benign":
        col = classes.index(ai)
        tokens = re.findall(r"\w+|[^\w\s]+", clean)
        reasons = explain(tokens, lambda xs: log_odds(model.predict_proba(xs)[:, col]))
    return {"kind": kind, "confidence": float(proba.max()), "ai": ai, "signature": hit and hit[1],
            "reasons": reasons, "evidence": str(text), "source": "Web firewall"}


def scan_email(text, why=True):
    clean = data.clean_email(text)
    if len(clean) < 15:
        raise ValueError("Paste a longer message. The model needs at least a sentence.")
    model = load("phishing")
    p = float(model.predict_proba([clean])[0][1])
    reasons = explain(clean.split(), lambda xs: log_odds(model.predict_proba(xs)[:, 1])) if why and p >= 0.5 else []
    return {"kind": "phishing" if p >= 0.5 else "benign", "confidence": max(p, 1 - p), "p": p,
            "signature": None, "reasons": reasons, "evidence": str(text), "source": "Email filter"}


def scan_flow(flow, why=True):
    bundle = load("network")
    row = {c: flow[c] if c in data.CATEGORICAL else float(flow[c]) for c in data.NET_COLS}
    rows = [row]
    if why:  # swap each feature for its normal value and see how far the attack score falls
        changed = [c for c in data.NET_COLS if row[c] != bundle["baseline"][c]]
        rows += [{**row, c: bundle["baseline"][c]} for c in changed]
    labels, p = net_predict(bundle["model"], bundle["threshold"], pd.DataFrame(rows, columns=data.NET_COLS))
    kind = "benign" if labels[0] == "normal" else str(labels[0])
    reasons = []
    if why and kind != "benign":
        reasons = sorted(((f"{c} = {row[c]:g}" if c not in data.CATEGORICAL else f"{c} = {row[c]}",
                           float(p[0] - q)) for c, q in zip(changed, p[1:]) if p[0] - q > 0.001),
                         key=lambda x: -x[1])[:6]
    text = (f"{row['protocol_type']}/{row['service']} flag={row['flag']} "
            f"count={row['count']:g} src_bytes={row['src_bytes']:g}")
    return {"kind": kind, "confidence": float(p[0]) if kind != "benign" else float(1 - p[0]), "p": float(p[0]),
            "threshold": bundle["threshold"], "signature": None, "reasons": reasons, "evidence": text,
            "source": "Network IDS"}


def to_incident(result, number):
    """Attach CVSS, the CIA goal at risk and a response to an alert."""
    name, vector, cia, fix = THREATS[result["kind"]]
    score = risk.cvss(vector)
    sure = result["confidence"] >= 0.9 or bool(result["signature"])
    return {"id": f"INC-{number:03d}", "time": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            "source": result["source"], "threat": name, "confidence": round(result["confidence"], 3),
            "cvss": score, "severity": risk.severity(score), "vector": vector, "cia": cia,
            "action": "Blocked (IPS)" if sure else "Alert for review (IDS)",
            "fix": fix, "evidence": result["evidence"][:200]}


@lru_cache(maxsize=1)
def samples():
    """Held-out rows the models never trained on."""
    return {n: pd.read_csv(data.MODELS / f"{n}_samples.csv", keep_default_na=False)
            for n in ("web", "phishing", "network")}


def simulate(n, seed=None):
    """Replay a mix of held-out traffic, about 60% of it harmless. Yields (result, was_attack)."""
    pool, events = samples(), []
    for i, (name, fn) in enumerate((("web", scan_web), ("phishing", scan_email), ("network", scan_flow))):
        df = pool[name]
        safe = df["label"].astype(str).isin(["benign", "0", "normal"])
        k = n // 3 + (i < n % 3)
        bad = round(k * 0.4)
        s = None if seed is None else seed + i
        picked = pd.concat([df[~safe].sample(bad, random_state=s), df[safe].sample(k - bad, random_state=s)])
        for idx, row in picked.iterrows():
            events.append((fn(row if name == "network" else row["text"], why=False), not safe[idx]))
    order = pd.Series(range(len(events))).sample(frac=1, random_state=seed)
    return [events[i] for i in order]
