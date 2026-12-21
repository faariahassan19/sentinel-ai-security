"""Train the three detectors and save them with held-out metrics.

Run:  python -m sentinel.train
"""
import json
import time

import joblib
import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import OneHotEncoder

from . import data

SEED = 42


def report(y_true, y_pred, labels):
    rep = classification_report(y_true, y_pred, labels=labels, output_dict=True, zero_division=0)
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", labels=labels, zero_division=0)),
        "per_class": {str(k): {m: float(rep[str(k)][m]) for m in ("precision", "recall", "f1-score", "support")}
                      for k in labels},
        "labels": [str(x) for x in labels],
        "confusion": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
    }


def group_split(df):
    return next(GroupShuffleSplit(1, test_size=0.2, random_state=SEED).split(df, groups=df["group"]))


def web_model():
    return make_pipeline(
        TfidfVectorizer(analyzer="char", ngram_range=(1, 4), min_df=3, max_features=60000, sublinear_tf=True),
        LogisticRegression(C=10, max_iter=1000, class_weight="balanced"))


def phishing_model():
    return make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=80000, sublinear_tf=True, stop_words="english"),
        LogisticRegression(C=10, max_iter=1000, class_weight="balanced"))


def train_web():
    df = data.load_web()
    tr, te = group_split(df)
    model = web_model().fit(df.text.iloc[tr], df.label.iloc[tr])
    out = report(df.label.iloc[te], model.predict(df.text.iloc[te]), ["benign", "sqli", "xss", "other_injection"])
    # Harder test: test on sources the model never trained on (attack or not).
    new = df.source.isin(["SQLiV3", "spamassassin subjects"])
    b = df[new]
    a = df[~new & ~df.group.isin(set(b.group))]
    pred = web_model().fit(a.text, a.label).predict(b.text)
    out["cross_dataset"] = report(b.label != "benign", pred != "benign", [False, True])
    out["cross_dataset"]["setup"] = "trained on HttpParams + CEAS subjects, tested on SQLiV3 attacks + SpamAssassin subjects"
    out["rows"] = {"train": len(tr), "test": len(te)}
    return model, out, df.iloc[te][["text", "label"]]


def train_phishing():
    df = data.load_phishing()
    tr, te = group_split(df)
    model = phishing_model().fit(df.text.iloc[tr], df.label.iloc[tr])
    out = report(df.label.iloc[te], model.predict(df.text.iloc[te]), [0, 1])
    a, b = df[df.source != "spamassassin"], df[df.source == "spamassassin"]
    out["cross_dataset"] = report(b.label, phishing_model().fit(a.text, a.label).predict(b.text), [0, 1])
    out["cross_dataset"]["setup"] = "trained on CEAS-08 + Nazario, tested on SpamAssassin"
    out["rows"] = {"train": len(tr), "test": len(te)}
    return model, out, df.iloc[te][["text", "label"]]


def net_predict(model, threshold, X):
    """Alert when P(any attack) passes the threshold, then name the likeliest attack family."""
    proba = model.predict_proba(X)
    classes = model.classes_
    normal = list(classes).index("normal")
    p_attack = 1 - proba[:, normal]
    attack_only = proba.copy()
    attack_only[:, normal] = -1
    labels = np.where(p_attack >= threshold, classes[attack_only.argmax(1)], "normal")
    return labels, p_attack


def train_network():
    train, test = data.load_network("train"), data.load_network("test")
    fit, val = train_test_split(train, test_size=0.15, random_state=SEED, stratify=train.label)
    model = make_pipeline(
        ColumnTransformer([("cat", OneHotEncoder(handle_unknown="ignore"), data.CATEGORICAL)],
                          remainder="passthrough"),
        RandomForestClassifier(150, min_samples_leaf=2, class_weight="balanced_subsample",
                               n_jobs=-1, random_state=SEED))
    model.fit(fit[data.NET_COLS], fit.label)
    # Threshold comes from validation data only: accept 1% false alarms on normal traffic.
    _, p_val = net_predict(model, 0.5, val[data.NET_COLS])
    threshold = float(np.quantile(p_val[(val.label == "normal").values], 0.99))
    pred, p = net_predict(model, threshold, test[data.NET_COLS])
    labels = ["normal", "dos", "probe", "r2l", "u2r"]
    out = report(test.label, pred, labels)
    truth = (test.label != "normal").values
    unseen = truth & ~test.attack.isin(set(train.attack)).values
    out["threshold"] = threshold
    out["binary"] = report(truth, pred != "normal", [False, True])
    out["binary_at_0.5"] = report(truth, p >= 0.5, [False, True])
    out["unseen_attack_recall"] = float((pred[unseen] != "normal").mean())
    out["unseen_attack_count"] = int(unseen.sum())
    out["rows"] = {"train": len(fit), "test": len(test)}
    normal = train[train.label == "normal"]
    baseline = {c: (normal[c].mode()[0] if c in data.CATEGORICAL else float(normal[c].median()))
                for c in data.NET_COLS}
    return {"model": model, "threshold": threshold, "baseline": baseline}, out, test


# Real spam is often explicit. Keep it out of the demo samples (training and scores still use it).
NOT_FOR_CLASS = (r"sex|penis|erect|viagra|cialis|\bmale\b|manhood|enlarge|porn|nude|naked|girl|\bbed\b|stud\b|inches|size|"
                 r"love|lover|lust|dick|cock|fuck|shit|bitch|pill|drug|pharm|medic|\bmen\b|wom[ae]n|orgasm|libido|intim|adult|"
                 r"performance|bigger|huge|thick|partner")


def main():
    data.download()
    data.MODELS.mkdir(exist_ok=True)
    metrics = {}
    for name, fn in (("web", train_web), ("phishing", train_phishing), ("network", train_network)):
        start = time.time()
        model, metrics[name], held_out = fn()
        joblib.dump(model, data.MODELS / f"{name}.joblib", compress=3)
        if name == "phishing":
            held_out = held_out[~held_out.text.str.contains(NOT_FOR_CLASS)]
        # Unseen rows only: the dashboard simulation replays these.
        (held_out.groupby("label", group_keys=False)[held_out.columns.tolist()]
         .apply(lambda g: g.sample(min(len(g), 150), random_state=SEED))
         .to_csv(data.MODELS / f"{name}_samples.csv", index=False))
        m = metrics[name]
        print(f"{name:9s} accuracy={m['accuracy']:.4f} macro_f1={m['macro_f1']:.4f} ({time.time() - start:.0f}s)")
    (data.MODELS / "metrics.json").write_text(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    main()
