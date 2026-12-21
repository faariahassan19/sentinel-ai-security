"""SentinelAI web front end.  Run: python app.py"""
import html
import json
import os
from collections import Counter
from pathlib import Path

import gradio as gr

from sentinel import crypto_lab as lab, data, detect, network, risk

if not (data.MODELS / "metrics.json").exists():
    from sentinel.train import main as train_all
    print("First run: downloading data and training the models (about two minutes)")
    train_all()

METRICS = json.loads((data.MODELS / "metrics.json").read_text())
CSS = (Path(__file__).parent / "style.css").read_text()
esc = html.escape  # every user-supplied string goes through this: a security tool must not have XSS


# ------------------------------------------------------------------ helpers
def tag(sev):
    return f'<span class="tag {sev}">{sev}</span>'


def card(title, body):
    return f'<div class="card"><h3>{title}</h3>{body}</div>'


def bars(rows, fmt="{:g}"):
    top = max((v for _, v in rows), default=0) or 1
    return "".join(f'<div class="bar" title="{esc(str(k))}: {fmt.format(v)}"><span class="name">{esc(str(k))}</span>'
                   f'<span><i style="width:{max(v, 0) / top * 100:.1f}%"></i></span>'
                   f'<span class="num">{fmt.format(v)}</span></div>' for k, v in rows)


def table(head, rows):
    th = "".join(f"<th>{h}</th>" for h in head)
    tr = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="scroll"><table class="t"><tr>{th}</tr>{tr}</table></div>'


def money(x):
    return f"-${-x:,.0f}" if x < 0 else f"${x:,.0f}"


def pct(x):
    return "over 99%" if x > 0.99 else f"{x:.0%}"


def duration(s):
    if s < 1:
        return "under a second"
    for unit, size in (("years", 31557600), ("days", 86400), ("hours", 3600), ("minutes", 60)):
        if s >= size:
            n = s / size
            return f"{n:,.0f} {unit}" if n < 1e6 else f"{n:.0e} {unit}"
    return f"{s:.0f} seconds"


def guard(fn):
    """Show bad input as a readable message instead of a stack trace."""
    def wrapped(*args):
        try:
            return fn(*args)
        except (ValueError, TypeError) as err:
            raise gr.Error(str(err) if isinstance(err, ValueError) else "Fill in every field with a number.",
                           print_exception=False)
    return wrapped


# ---------------------------------------------------------------- incidents
def log(result, incidents):
    if result["kind"] == "benign":
        return incidents
    return incidents + [detect.to_incident(result, len(incidents) + 1)]


def dashboard(incidents):
    blocked = sum(i["action"].startswith("Blocked") for i in incidents)
    worst = max((i["cvss"] for i in incidents), default=0)
    stats = [(len(incidents), "incidents this session"), (blocked, "blocked automatically (IPS)"),
             (len(incidents) - blocked, "waiting for human review (IDS)"),
             (f"{worst:.1f}" if incidents else "–", "highest CVSS score")]
    out = '<div class="stats">' + "".join(f'<div class="stat"><b>{v}</b><span>{k}</span></div>' for v, k in stats) + "</div>"
    if not incidents:
        return out + ('<div class="card" style="margin-top:12px"><p>No incidents yet. Run the simulation, or scan '
                      'something in the other tabs. Every alert lands here.</p></div>')
    cia = Counter(i["cia"] for i in incidents)
    out += '<div class="two" style="margin:12px 0">'
    out += card("Incidents by threat", bars(Counter(i["threat"] for i in incidents).most_common()))
    out += card("Security goal at risk (CIA)", bars([(g, cia[g]) for g in ("Confidentiality", "Integrity", "Availability")]))
    ranked = sorted(incidents, key=lambda i: (-i["cvss"], -i["confidence"]))[:25]
    rows = [(i["id"], f'{tag(i["severity"])} {i["cvss"]}', i["threat"], i["source"], f'{pct(i["confidence"])}',
             i["action"], f'<code>{esc(i["evidence"][:90])}</code>') for i in ranked]
    title = "Most urgent first" + (f" (top 25 of {len(incidents)})" if len(incidents) > 25 else "")
    return out + "</div>" + card(title, table(
        ["ID", "Severity", "Threat", "Found by", "AI confidence", "Response", "Evidence"], rows))


def run_simulation(n, incidents):
    events = detect.simulate(int(n))
    for result, _ in events:
        incidents = log(result, incidents)
    attacks = [r["kind"] != "benign" for r, bad in events if bad]
    alarms = sum(r["kind"] != "benign" for r, bad in events if not bad)
    note = (f"Replayed **{len(events)}** events the models never trained on. Caught **{sum(attacks)} of {len(attacks)}** "
            f"attacks, with **{alarms}** false alarm{'' if alarms == 1 else 's'} on {len(events) - len(attacks)} harmless events.")
    return incidents, note


def verdict(result, safe_text):
    why = ""
    if result["reasons"]:
        top = result["reasons"][0][1]
        why = card("What drove the decision", bars([(k, v / top * 100) for k, v in result["reasons"]], "{:.0f}")
                   + '<p class="muted">Each part was removed or reset in turn. A longer bar means the score fell further '
                     'without it (strongest = 100).</p>')
    if result["kind"] == "benign":
        return card("Result", f'<p class="verdict safe">{safe_text}</p>'
                    f'<p class="muted">AI confidence {pct(result["confidence"])}. Nothing was logged.</p>')
    i = detect.to_incident(result, 0)
    body = (f'<p class="verdict danger">{i["threat"]}</p><p>{tag(i["severity"])} CVSS {i["cvss"]} '
            f'<code>{i["vector"]}</code></p><p>Main goal at risk: <b>{i["cia"]}</b></p>'
            f'<p>Response: <b>{i["action"]}</b></p><p>Fix: {i["fix"]}</p>')
    if "ai" in result:
        sig = f'matched “{result["signature"]}”' if result["signature"] else "no match"
        ai = detect.THREATS[result["ai"]][0] if result["ai"] != "benign" else "looks safe"
        body += f'<p class="muted">Signature rules: {sig}. AI model: {ai} ({pct(result["confidence"])}).</p>'
    else:
        body += f'<p class="muted">AI confidence {pct(result["confidence"])}.</p>'
    return card("Result", body) + why


@guard
def do_web(text, incidents):
    r = detect.scan_web(text or "")
    return verdict(r, "Looks safe. Let it through."), log(r, incidents)


@guard
def do_email(text, incidents):
    r = detect.scan_email(text or "")
    return verdict(r, "Looks legitimate"), log(r, incidents)


FLOW_KINDS = {"Normal traffic": "normal", "Denial of service (DoS)": "dos", "Port scan / probe": "probe",
              "Remote break-in (R2L)": "r2l", "Privilege escalation (U2R)": "u2r"}
FLOW_FIELDS = ["duration", "src_bytes", "dst_bytes", "count", "serror_rate"]


def pick_flow(kind):
    df = detect.samples()["network"]
    row = df[df.label == FLOW_KINDS[kind]].sample(1).iloc[0].to_dict()
    text = (f"Loaded a real recorded connection. Protocol `{row['protocol_type']}`, service `{row['service']}`, "
            f"flag `{row['flag']}`. True label: **{row['attack']}**.")
    return [row, text] + [float(row[f]) for f in FLOW_FIELDS]


@guard
def do_flow(row, *rest):
    *values, incidents = rest
    if not row:
        raise ValueError("Load a connection first.")
    r = detect.scan_flow({**row, **dict(zip(FLOW_FIELDS, values))})
    return verdict(r, "Normal traffic"), log(r, incidents)


@guard
def do_amp(name, mbps, victim):
    factor = risk.AMPLIFIERS[name]
    a = risk.amplification(mbps, factor, victim)
    down = a["load_pct"] >= 100
    return card("Result", f'<p class="verdict {"danger" if down else "safe"}">{a["attack_gbps"]:,.2f} Gbps reaches the victim</p>'
                f'<p>{mbps:g} Mbps × {factor:g} = {a["attack_gbps"]:,.2f} Gbps, which is <b>{a["load_pct"]:,.0f}%</b> of a '
                f'{victim:g} Gbps link. {"The link is overwhelmed." if down else "The link survives."}</p>'
                f'<p>An attacker needs only <b>{a["mbps_to_saturate"]:,.2f} Mbps</b> to fill this link.</p>'
                '<p class="muted">Defences: block spoofed source addresses (BCP 38), close open resolvers, '
                'rate-limit responses, and use a DDoS scrubbing service.</p>')


# --------------------------------------------------------------------- risk
def do_cvss(*choices):
    parts = []
    for (key, (_, options)), chosen in zip(risk.CVSS_OPTIONS.items(), choices):
        parts.append(f"{key}:{next(k for k, v in options.items() if v == chosen)}")
    vector = "/".join(parts)
    score = risk.cvss(vector)
    return card("CVSS 3.1 base score", f'<p class="verdict">{score} {tag(risk.severity(score))}</p><p><code>{vector}</code></p>')


CONTROLS = [["Web application firewall", 25, 0.5, 15000], ["Staff phishing training", 25, 1.2, 6000],
            ["Offline backups", 5, 2, 9000], ["Premium 24/7 security team", 10, 0.3, 120000]]


@guard
def do_risk(asset, exposure, aro, controls):
    base = risk.quantitative(asset, exposure, aro)
    rows = []
    for name, ef, rate, cost in controls:
        if not str(name or "").strip():
            continue
        try:
            ef, rate, cost = float(ef), float(rate), float(cost)
        except (TypeError, ValueError):
            raise ValueError(f"Fill in every number for “{name}”.")
        if cost < 0:
            raise ValueError("Yearly cost cannot be negative.")
        rows.append((str(name), cost, risk.control_value(asset, base["ale"], ef, rate, cost)))
    rows.sort(key=lambda r: -r[2]["net"])
    body = table(["Control", "ALE after", "Yearly cost", "Net value per year", "Return", "Verdict"],
                 [(esc(n), money(v["ale_after"]), money(c), money(v["net"]),
                   "–" if v["rosi"] is None else f'{v["rosi"]:,.0f}%',
                   "<b>Worth it</b>" if v["net"] > 0 else "Costs more than it saves") for n, c, v in rows])
    return (f'<div class="stats"><div class="stat"><b>{money(base["sle"])}</b><span>SLE = asset value × exposure</span></div>'
            f'<div class="stat"><b>{money(base["ale"])}</b><span>ALE = SLE × ARO (loss per year)</span></div></div>'
            + '<div style="height:12px"></div>'
            + card("Which control should we buy?", body + '<p class="muted">Net value = ALE before − ALE after − yearly '
                   'cost. Each control is judged on its own, so savings do not add up.</p>'))


# ------------------------------------------------------------------- crypto
@guard
def do_rsa(p, q, e, m):
    r = lab.rsa_steps(p, q, e, m)
    p, q, e, m = map(int, (p, q, e, m))
    return card("Working", table(["Step", "Calculation", "Result"], [
        ("Modulus n", f"{p} × {q}", r["n"]), ("φ(n)", f"({p} − 1) × ({q} − 1)", r["phi"]),
        ("Private key d", f"{e}⁻¹ mod {r['phi']}", r["d"]), ("Encrypt", f"{m}^{e} mod {r['n']}", f"<b>{r['cipher']}</b>"),
        ("Decrypt", f"{r['cipher']}^{r['d']} mod {r['n']}", f"<b>{r['plain']}</b>")]))


@guard
def do_dh(p, g, a, b):
    r = lab.dh_steps(p, g, a, b)
    p, g, a, b = map(int, (p, g, a, b))
    return card("Working", table(["Who", "Calculation", "Result"], [
        ("Alice sends", f"{g}^{a} mod {p}", r["A"]), ("Bob sends", f"{g}^{b} mod {p}", r["B"]),
        ("Alice computes", f"{r['B']}^{a} mod {p}", f"<b>{r['alice']}</b>"),
        ("Bob computes", f"{r['A']}^{b} mod {p}", f"<b>{r['bob']}</b>"),
        ("Eve tries every exponent", f"finds {g}^{r['eve_exponent']} = {r['A']}", f"<b>{r['eve_secret']}</b>")])
        + '<p class="muted">Eve wins because p is tiny. Real systems use primes of 2048 bits or more. Plain '
          'Diffie–Hellman also needs signatures, or an attacker in the middle can swap the keys.</p>')


def do_modes():
    images, ecb, cbc = lab.ecb_cbc_images()
    return (*images, f"Repeated ciphertext blocks: **ECB {ecb:.0%}**, **CBC {cbc:.0%}**. ECB turns equal blocks into equal "
                     "ciphertext, so the outline survives. CBC mixes each block with the one before it.")


@guard
def do_password(pw):
    r, h = lab.check_password(pw), lab.hash_password(pw)
    notes = "".join(f"<p>{esc(n)}</p>" for n in r["notes"]) or "<p>No common patterns found.</p>"
    return ('<div class="two">' + card("Strength", f'<p class="verdict">{r["label"]}</p><p>About {r["bits"]:.0f} bits</p>{notes}'
            + table(["If stored with", "Average time to crack"], [(k, duration(v)) for k, v in r["crack_seconds"].items()])
            + '<p class="muted">Rough estimate that assumes random guessing at 10¹¹ (MD5) or 10⁴ (scrypt) tries a second.</p>')
            + card("Why salt matters", table(["Method", "Stored value"], [
                ("MD5, same every time", f"<code>{h['md5']}</code>"), ("scrypt, first save", f"<code>{h['scrypt_1']}</code>"),
                ("scrypt, second save", f"<code>{h['scrypt_2']}</code>")])) + "</div>")


@guard
def do_seal(incidents, key):
    if not incidents:
        raise ValueError("There are no incidents to seal yet. Run the simulation on the Dashboard first.")
    key = key or lab.new_keypair()
    return lab.seal(json.dumps(incidents[:50], indent=2, ensure_ascii=False), key), key


@guard
def do_unseal(envelope, key):
    if not key:
        raise ValueError("Seal a report first.")
    return lab.unseal(envelope, key)


# ------------------------------------------------------------------ network
ZONES_HTML = """<div class="zones"><div class="zone"><b>Internet</b>Untrusted. Customers and attackers.</div>
<div class="wall">Firewall + IPS</div><div class="zone dmz"><b>DMZ</b><div class="inner"><div>Web server behind the AI web firewall</div>
<div>Mail gateway with the AI phishing filter</div></div></div><div class="wall">Internal firewall + IDS</div>
<div class="zone in"><b>Trusted zones</b><div class="inner"><div>Internal users</div><div>Database</div><div>Management</div></div></div></div>"""


def do_firewall(src, dst, service):
    action, n, why = network.check(src, dst, network.SERVICES[service])
    rule = f"Rule {n}: " if n else ""
    return card("Decision", f'<p class="verdict {"safe" if action == "ALLOW" else "danger"}">{action}</p><p>{rule}{why}.</p>')


def rules_table():
    def ports(p):
        return "any" if p is None else ", ".join(map(str, sorted(p)))
    rows = [(i, s, d or "anywhere", ports(p), a, w) for i, (s, d, p, a, w) in enumerate(network.RULES, 1)]
    rows.append((len(rows) + 1, "anywhere", "anywhere", "any", "DENY", "Default deny"))
    return card("Firewall rules (first match wins)", table(["#", "From", "To", "Ports", "Action", "Reason"], rows))


# ------------------------------------------------------------------ results
def results_html():
    m = METRICS
    names = {"benign": "Safe", "sqli": "SQL injection", "xss": "XSS", "other_injection": "Other injection", "0": "Legitimate",
             "1": "Phishing or spam", "normal": "Normal", "dos": "DoS", "probe": "Probe", "r2l": "Remote break-in",
             "u2r": "Privilege escalation"}

    def per_class(r):
        return table(["Class", "Precision", "Recall", "F1", "Test rows"], [
            (names[k], f'{v["precision"]:.1%}', f'{v["recall"]:.1%}', f'{v["f1-score"]:.1%}', f'{v["support"]:,.0f}')
            for k, v in r["per_class"].items()])

    def new_source(r):
        t = r["cross_dataset"]["per_class"]
        safe, bad = list(t.values())
        return (f'<p><b>On data from new sources:</b> caught {bad["recall"]:.1%} of attacks, with false alarms on '
                f'{1 - safe["recall"]:.1%} of safe items.</p><p class="muted">{r["cross_dataset"]["setup"]}.</p>')

    n, b = m["network"], m["network"]["binary"]["per_class"]
    return ('<div class="two">'
            + card("Web attacks: character patterns + logistic regression", per_class(m["web"]) + new_source(m["web"]))
            + card("Phishing: word patterns + logistic regression", per_class(m["phishing"]) + new_source(m["phishing"]))
            + card("Network intrusion: random forest on NSL-KDD", per_class(n)
                   + f'<p><b>Attack or not:</b> caught {b["True"]["recall"]:.1%} of attacks, with false alarms on '
                     f'{1 - b["False"]["recall"]:.1%} of normal traffic.</p><p><b>Attack types never seen in training:</b> '
                     f'caught {n["unseen_attack_recall"]:.1%} of {n["unseen_attack_count"]:,}.</p>')
            + card("What this system cannot do", "<p>Remote break-ins look like normal logins, so the network model misses most of them.</p>"
                   "<p>The phishing data is mostly from 2008 or earlier, so modern brand emails can trigger false alarms.</p>"
                   "<p>NSL-KDD is a classic teaching dataset, not live traffic. Retrain on your own traffic before real use.</p>"
                   "<p>Low-confidence alerts go to a person instead of being blocked.</p>") + "</div>")


# ------------------------------------------------------------------- layout
font = gr.themes.GoogleFont("IBM Plex Sans")
THEME = gr.themes.Base(primary_hue="blue", neutral_hue="slate", font=[font, "system-ui", "sans-serif"],
                       font_mono=[gr.themes.GoogleFont("IBM Plex Mono"), "monospace"]).set(
    button_primary_background_fill="#2459b8", button_primary_background_fill_hover="#1b4590", button_primary_text_color="#fff",
    body_background_fill="#edf1f6", block_background_fill="#fff", input_background_fill="#fff", block_radius="8px")
LIGHT = "() => document.body.classList.remove('dark')"

with gr.Blocks(title="SentinelAI") as demo:
    incidents, keypair, flow = gr.State([]), gr.State(""), gr.State(None)
    gr.HTML('<div class="mast"><h1>SentinelAI</h1><p>AI models spot web attacks, phishing and network intrusions. '
            'Each alert gets a severity score and a response, and the risk tools put a price on it.</p></div>', padding=False)
    with gr.Tab("Dashboard"):
        with gr.Row(equal_height=True):
            sim_n = gr.Slider(15, 150, 60, step=15, label="Events to replay", scale=3)
            sim_btn = gr.Button("Run attack simulation", variant="primary", scale=1)
            clear_btn = gr.Button("Clear incidents", scale=1)
        sim_note = gr.Markdown()
        dash = gr.HTML(dashboard([]), padding=False)
    with gr.Tab("Web firewall"):
        gr.Markdown("Paste anything a visitor might type into a website form or address. Nothing is executed.")
        with gr.Row():
            with gr.Column():
                web_in = gr.Textbox(label="Input to scan", lines=4)
                web_btn = gr.Button("Scan input", variant="primary")
                gr.Examples([["' OR '1'='1' --"], ["<img src=x onerror=alert(1)>"], ["../../../etc/passwd"],
                             ["1; DROP TABLE users"], ["Miles O'Brien, 12 Main Street"]], web_in, label="Try one")
            web_out = gr.HTML(padding=False)
    with gr.Tab("Phishing"):
        gr.Markdown("Paste an email. The model looks for the wording of social engineering: urgency, threats and requests to click.")
        with gr.Row():
            with gr.Column():
                mail_in = gr.Textbox(label="Email text", lines=9)
                mail_btn = gr.Button("Check email", variant="primary")
                gr.Examples([["Your account has been suspended. Verify your password immediately at http://secure-login.example.com or it will be closed within 24 hours."],
                             ["Hey, are you coming to class today? The professor said the quiz is on Thursday, so bring your notes."]],
                            mail_in, label="Try one")
            mail_out = gr.HTML(padding=False)
    with gr.Tab("Network and DDoS"):
        gr.Markdown("### Intrusion detection")
        with gr.Row():
            with gr.Column():
                kind = gr.Dropdown(list(FLOW_KINDS), value="Denial of service (DoS)", label="Type of connection")
                load_btn = gr.Button("Load a recorded connection")
                flow_note = gr.Markdown()
                with gr.Row():
                    f_dur = gr.Number(label="Duration (s)", minimum=0)
                    f_src = gr.Number(label="Bytes sent", minimum=0)
                    f_dst = gr.Number(label="Bytes received", minimum=0)
                with gr.Row():
                    f_count = gr.Slider(0, 511, step=1, label="Connections to same host in 2 s")
                    f_err = gr.Slider(0, 1, step=0.01, label="Half-open (SYN error) rate")
                flow_btn = gr.Button("Analyse connection", variant="primary")
            flow_out = gr.HTML(padding=False)
        gr.Markdown("### DDoS amplification calculator")
        with gr.Row():
            with gr.Column():
                amp_kind = gr.Dropdown([(f"{k}: up to {v:g}×", k) for k, v in risk.AMPLIFIERS.items()], value="DNS",
                                       label="Abused service (US-CERT factors)")
                amp_mbps = gr.Number(100, label="Attacker bandwidth (Mbps)", minimum=0)
                amp_vic = gr.Number(1, label="Victim link (Gbps)", minimum=0)
                amp_btn = gr.Button("Calculate", variant="primary")
            amp_out = gr.HTML(padding=False)
    with gr.Tab("Risk"):
        gr.Markdown("### Cost of a risk, and which control is worth buying\nThe figures are examples. Change any of them.")
        with gr.Row():
            r_asset = gr.Number(200000, label="Asset value ($)", minimum=0)
            r_ef = gr.Slider(0, 100, 25, label="Exposure factor (% lost per incident)")
            r_aro = gr.Number(2, label="ARO (incidents per year)", minimum=0)
        r_controls = gr.Dataframe(CONTROLS, headers=["Control", "Exposure after (%)", "ARO after", "Yearly cost ($)"],
                                  datatype=["str", "number", "number", "number"], type="array", interactive=True,
                                  label="Controls to compare")
        r_btn = gr.Button("Calculate risk", variant="primary")
        r_out = gr.HTML(padding=False)
        gr.Markdown("### CVSS 3.1 calculator")
        with gr.Row():
            cv = [gr.Radio(list(o.values()), value=list(o.values())[0 if k in ("AV", "AC", "PR", "UI", "S") else 2], label=label,
                           min_width=230) for k, (label, o) in risk.CVSS_OPTIONS.items()]
        cv_out = gr.HTML(padding=False)
    with gr.Tab("Crypto lab"):
        with gr.Row():
            with gr.Column():
                gr.Markdown("### RSA by hand")
                with gr.Row():
                    rsa_in = [gr.Number(v, label=k, precision=0, min_width=90) for k, v in
                              (("Prime p", 61), ("Prime q", 53), ("Public e", 17), ("Message", 65))]
                rsa_btn = gr.Button("Encrypt and decrypt", variant="primary")
                rsa_out = gr.HTML(padding=False)
            with gr.Column():
                gr.Markdown("### Diffie–Hellman key exchange")
                with gr.Row():
                    dh_in = [gr.Number(v, label=k, precision=0, min_width=90) for k, v in
                             (("Prime p", 23), ("Base g", 5), ("Alice's secret", 6), ("Bob's secret", 15))]
                dh_btn = gr.Button("Exchange keys", variant="primary")
                dh_out = gr.HTML(padding=False)
        gr.Markdown("### Why ECB mode is unsafe")
        mode_btn = gr.Button("Encrypt the picture both ways", variant="primary")
        with gr.Row():
            mode_imgs = [gr.Image(label=x, height=230, interactive=False, buttons=[]) for x in ("Original", "AES in ECB mode", "AES in CBC mode")]
        mode_note = gr.Markdown()
        gr.Markdown("### Password check\nUse a made-up password. Nothing is saved.")
        with gr.Row(equal_height=True):
            pw_in = gr.Textbox("P@ssw0rd1!", label="Password to test", scale=4)
            pw_btn = gr.Button("Check password", variant="primary", scale=1)
        pw_out = gr.HTML(padding=False)
        gr.Markdown("### Sealed incident report\nLocks your session's incidents with AES-256-CBC, HMAC-SHA256 and RSA-2048. "
                    "Change one character of the sealed text, then try to open it.")
        with gr.Row():
            seal_btn = gr.Button("Seal report", variant="primary")
            open_btn = gr.Button("Verify and open")
        with gr.Row():
            sealed = gr.Textbox(label="Sealed report", lines=8, max_lines=8, interactive=True)
            opened = gr.Textbox(label="Opened report", lines=8, max_lines=8, interactive=False)
    with gr.Tab("Network design"):
        gr.HTML(ZONES_HTML, padding=False)
        gr.Markdown("### Test the firewall")
        with gr.Row():
            fw_in = [gr.Dropdown(network.ZONES, value="DMZ", label="From"),
                     gr.Dropdown(network.ZONES, value="Internal users", label="To"),
                     gr.Dropdown(list(network.SERVICES), value="RDP (3389)", label="Service")]
        fw_out = gr.HTML(padding=False)
        gr.HTML(rules_table(), padding=False)
    with gr.Tab("Model results"):
        gr.Markdown("All scores come from data the models did not train on.")
        gr.HTML(results_html(), padding=False)

    incidents.change(dashboard, incidents, dash)
    sim_btn.click(run_simulation, [sim_n, incidents], [incidents, sim_note])
    clear_btn.click(lambda: ([], ""), None, [incidents, sim_note])
    web_btn.click(do_web, [web_in, incidents], [web_out, incidents])
    mail_btn.click(do_email, [mail_in, incidents], [mail_out, incidents])
    fields = [f_dur, f_src, f_dst, f_count, f_err]
    load_btn.click(pick_flow, kind, [flow, flow_note] + fields)
    flow_btn.click(do_flow, [flow] + fields + [incidents], [flow_out, incidents])
    amp_btn.click(do_amp, [amp_kind, amp_mbps, amp_vic], amp_out)
    r_btn.click(do_risk, [r_asset, r_ef, r_aro, r_controls], r_out)
    for c in cv:
        c.change(do_cvss, cv, cv_out)
    rsa_btn.click(do_rsa, rsa_in, rsa_out)
    dh_btn.click(do_dh, dh_in, dh_out)
    mode_btn.click(do_modes, None, mode_imgs + [mode_note])
    pw_btn.click(do_password, pw_in, pw_out)
    seal_btn.click(do_seal, [incidents, keypair], [sealed, keypair])
    open_btn.click(do_unseal, [sealed, keypair], opened)
    for c in fw_in:
        c.change(do_firewall, fw_in, fw_out)
    demo.load(None, js=LIGHT)
    demo.load(pick_flow, kind, [flow, flow_note] + fields)
    demo.load(do_cvss, cv, cv_out)
    demo.load(do_firewall, fw_in, fw_out)
    demo.load(do_risk, [r_asset, r_ef, r_aro, r_controls], r_out)


def launch(**kwargs):
    return demo.launch(theme=THEME, css=CSS, **kwargs)


if __name__ == "__main__":
    launch(share=os.getenv("SHARE") == "1")
