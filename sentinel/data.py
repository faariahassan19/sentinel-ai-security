"""Download, clean and label the public datasets used by SentinelAI."""
import json
import re
import urllib.request
from pathlib import Path
from urllib.parse import unquote_plus

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
DATA, MODELS = ROOT / "data", ROOT / "models"
GH = "https://raw.githubusercontent.com/"
FILES = {
    "http_params.csv": GH + "Morzeux/HttpParamsDataset/master/payload_full.csv",
    "sqliv3.json": GH + "nidnogg/sqliv5-dataset/main/SQLiV3_clean.json",
    "ceas08.csv": GH + "rokibulroni/Phishing-Email-Dataset/main/CEAS_08.csv",
    "nazario.csv": GH + "rokibulroni/Phishing-Email-Dataset/main/Nazario.csv",
    "spamassassin.csv": GH + "rokibulroni/Phishing-Email-Dataset/main/SpamAssasin.csv",
    "nsl_train.txt": GH + "defcom17/NSL_KDD/master/KDDTrain%2B.txt",
    "nsl_test.txt": GH + "defcom17/NSL_KDD/master/KDDTest%2B.txt",
    "common_passwords.txt": GH + "danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt",
}


def download():
    """Fetch any dataset that is not on disk yet."""
    DATA.mkdir(exist_ok=True)
    for name, url in FILES.items():
        target = DATA / name
        if target.exists():
            continue
        print("downloading", name)
        part = target.with_suffix(".part")
        urllib.request.urlretrieve(url, part)
        part.rename(target)


# ---------------------------------------------------------------- web attacks
def normalise_web(text):
    """Undo URL encoding (twice, to catch double encoding), lower-case, squeeze spaces.

    Every number becomes 0: `7=7` and `4683=4683` are the same trick, and the exact
    digits only teach the model which tool generated the training data.
    """
    text = re.sub(r"\d+", "0", unquote_plus(unquote_plus(str(text))))
    return re.sub(r"\s+", " ", text).strip().lower()


def template(text):
    """Collapse numbers and quoted strings so near-identical payloads share a key.

    Automated tools generate thousands of payloads that differ only by a random
    number. Keeping each template on one side of the split stops the model being
    tested on something it has effectively already seen.
    """
    text = re.sub(r"'[a-z]{4}'", "'s'", normalise_web(text))
    return re.sub(r"\s+", "", text)


WEB_LABELS = {"norm": "benign", "valid": "benign", "sqli": "sqli", "xss": "xss",
              "path-traversal": "other_injection", "cmdi": "other_injection"}


def load_web():
    a = pd.read_csv(DATA / "http_params.csv", keep_default_na=False)[["payload", "attack_type"]]
    a.columns = ["text", "label"]
    a["source"] = "HttpParams"
    b = pd.DataFrame(json.loads((DATA / "sqliv3.json").read_text(encoding="utf-8")))
    b.columns = ["text", "label"]
    b["source"] = "SQLiV3"
    # SQLiV3's "valid" rows are raw SQL (nobody should type that into a web form, so it is not a
    # safe example) or copies of HttpParams rows. Only its attacks are used.
    b = b[b.label == "sqli"]
    # Everyday free text: subject lines of legitimate emails.
    mails = []
    for name in ("ceas08", "spamassassin"):
        d = pd.read_csv(DATA / f"{name}.csv", usecols=["subject", "label"], keep_default_na=False)
        mails.append(pd.DataFrame({"text": d[d.label == 0].subject, "label": "norm", "source": f"{name} subjects"}))
    df = pd.concat([a, b, *mails], ignore_index=True)
    df["label"] = df["label"].map(WEB_LABELS)
    df["text"] = df["text"].map(normalise_web)
    df = df[df["text"] != ""].drop_duplicates("text")
    df["group"] = df["text"].map(template)
    return df.reset_index(drop=True)


# ------------------------------------------------------------------- phishing
def clean_email(text):
    text = re.sub(r"<[^>]+>", " ", str(text)[:6000])
    text = re.sub(r"(https?://|www\.)\S+", " linktoken ", text)
    text = re.sub(r"\S+@\S+", " emailtoken ", text)
    return re.sub(r"\s+", " ", text).strip().lower()


def load_phishing():
    frames = []
    for name in ("ceas08", "nazario", "spamassassin"):
        d = pd.read_csv(DATA / f"{name}.csv", keep_default_na=False)
        frames.append(pd.DataFrame({"text": (d["subject"] + " " + d["body"]).map(clean_email),
                                    "label": d["label"].astype(int), "source": name}))
    df = pd.concat(frames, ignore_index=True)
    df = df[df["text"].str.len() > 20].copy()
    # The same campaign with different numbers counts as one email.
    df["group"] = df["text"].str.replace(r"[\d\W]+", "", regex=True).str[:200]
    return df.drop_duplicates("group").reset_index(drop=True)


# -------------------------------------------------------------- network flows
NET_COLS = """duration protocol_type service flag src_bytes dst_bytes land wrong_fragment urgent hot
num_failed_logins logged_in num_compromised root_shell su_attempted num_root num_file_creations num_shells
num_access_files num_outbound_cmds is_host_login is_guest_login count srv_count serror_rate srv_serror_rate
rerror_rate srv_rerror_rate same_srv_rate diff_srv_rate srv_diff_host_rate dst_host_count dst_host_srv_count
dst_host_same_srv_rate dst_host_diff_srv_rate dst_host_same_src_port_rate dst_host_srv_diff_host_rate
dst_host_serror_rate dst_host_srv_serror_rate dst_host_rerror_rate dst_host_srv_rerror_rate""".split()
CATEGORICAL = ["protocol_type", "service", "flag"]
FAMILIES = {
    "dos": "back land neptune pod smurf teardrop apache2 udpstorm processtable mailbomb worm",
    "probe": "satan ipsweep nmap portsweep mscan saint",
    "r2l": "guess_passwd ftp_write imap phf multihop warezmaster warezclient spy xlock xsnoop snmpguess "
           "snmpgetattack httptunnel sendmail named",
    "u2r": "buffer_overflow loadmodule rootkit perl sqlattack xterm ps",
}
FAMILY = {attack: fam for fam, names in FAMILIES.items() for attack in names.split()}
FAMILY["normal"] = "normal"


def load_network(split):
    df = pd.read_csv(DATA / f"nsl_{split}.txt", header=None, names=NET_COLS + ["attack", "difficulty"])
    df["label"] = df["attack"].map(FAMILY)
    if df["label"].isna().any():
        raise ValueError("unmapped attack names in NSL-KDD")
    # 'difficulty' was derived from other people's classifiers, so it must not be a feature.
    return df.drop(columns="difficulty")
