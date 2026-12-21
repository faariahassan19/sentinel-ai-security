"""Extra experiments for the report: compare models, then remove one part at a time.

Run after training:  python experiments.py
"""
import json
import re
import time
import warnings

import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import MinMaxScaler, OneHotEncoder, StandardScaler
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier

from sentinel import data, train
from sentinel.detect import SIGNATURES

warnings.filterwarnings("ignore")
SEED = train.SEED


def binary(y, p):
    y, p = np.asarray(y, bool), np.asarray(p, bool)
    return {"caught": float(p[y].mean()), "false_alarms": float(p[~y].mean())}


def compare_text(name, df, vectoriser, safe, new_sources):
    """Same split and same features for every model, plus the new-source test."""
    tr, te = train.group_split(df)
    is_new = df.source.isin(new_sources).values
    b = df[is_new]
    a = df[~is_new & ~df.group.isin(set(b.group)).values]
    sets = [(df.iloc[tr], df.iloc[te]), (a, b)]
    feats = []
    for x, y in sets:
        v = vectoriser()
        feats.append((v.fit_transform(x.text), v.transform(y.text)))
    rows = {}
    for label, make in (("Naive Bayes", lambda: MultinomialNB()),
                        ("Decision tree", lambda: DecisionTreeClassifier(max_depth=30, class_weight="balanced", random_state=SEED)),
                        ("Linear SVM", lambda: LinearSVC(class_weight="balanced", random_state=SEED)),
                        ("Logistic regression", lambda: LogisticRegression(C=10, max_iter=1000, class_weight="balanced"))):
        start = time.time()
        (x, xt), (n, nt) = feats
        p = make().fit(x, sets[0][0].label).predict(xt)
        y = sets[0][1].label
        q = make().fit(n, a.label).predict(nt)
        rows[label] = {"accuracy": float(accuracy_score(y, p)), "macro_f1": float(f1_score(y, p, average="macro")),
                       "new": binary(b.label != safe, q != safe), "seconds": round(time.time() - start, 1)}
        print(name, label, rows[label], flush=True)
    return rows


def compare_network():
    full, test = data.load_network("train"), data.load_network("test")
    fit, val = train_test_split(full, test_size=0.15, random_state=SEED, stratify=full.label)
    numeric = [c for c in data.NET_COLS if c not in data.CATEGORICAL]
    truth = (test.label != "normal").values
    rows = {}
    for label, clf, scale in (
            ("Naive Bayes", MultinomialNB(), MinMaxScaler(clip=True)),
            ("Logistic regression", LogisticRegression(max_iter=300, class_weight="balanced"), StandardScaler()),
            ("Decision tree", DecisionTreeClassifier(min_samples_leaf=2, class_weight="balanced", random_state=SEED), "passthrough"),
            ("Random forest", RandomForestClassifier(150, min_samples_leaf=2, class_weight="balanced_subsample",
                                                     n_jobs=-1, random_state=SEED), "passthrough")):
        prep = ColumnTransformer([("cat", OneHotEncoder(handle_unknown="ignore"), data.CATEGORICAL), ("num", scale, numeric)])
        m = make_pipeline(prep, clf).fit(fit[data.NET_COLS], fit.label)
        _, pv = train.net_predict(m, 0.5, val[data.NET_COLS])
        thr = float(np.quantile(pv[(val.label == "normal").values], 0.99))
        out = {"threshold": thr}
        for key, t in (("tuned", max(thr, 1e-6)), ("at_0.5", 0.5)):
            p, _ = train.net_predict(m, t, test[data.NET_COLS])
            out[key] = {"accuracy": float(accuracy_score(test.label, p)),
                        "macro_f1": float(f1_score(test.label, p, average="macro")), **binary(truth, p != "normal")}
        rows[label] = out
        print("network", label, out, flush=True)
    return rows


def remove_parts(df):
    """Web detector: what do number masking and signature rules each add?"""
    tr, te = train.group_split(df)
    test = df.iloc[te]
    model = train.web_model().fit(df.text.iloc[tr], df.label.iloc[tr])
    ai = model.predict(test.text) != "benign"
    rules = test.text.map(lambda t: any(re.search(rx, t) for _, _, rx in SIGNATURES)).values
    y = test.label != "benign"
    rows = {"AI + rules": binary(y, ai | rules), "AI only": binary(y, ai), "Rules only": binary(y, rules)}
    new = df.source.isin(["SQLiV3", "spamassassin subjects"])
    b = df[new]
    a = df[~new & ~df.group.isin(set(b.group))]
    ai = train.web_model().fit(a.text, a.label).predict(b.text) != "benign"
    rules = b.text.map(lambda t: any(re.search(rx, t) for _, _, rx in SIGNATURES)).values
    y = b.label != "benign"
    rows["new sources"] = {"AI + rules": binary(y, ai | rules), "AI only": binary(y, ai), "Rules only": binary(y, rules)}
    print("parts", json.dumps(rows, indent=1), flush=True)
    return rows


if __name__ == "__main__":
    web, mail = data.load_web(), data.load_phishing()
    results = {
        "web": compare_text("web", web, lambda: TfidfVectorizer(analyzer="char", ngram_range=(1, 4), min_df=3, max_features=60000,
                                                               sublinear_tf=True), "benign", ["SQLiV3", "spamassassin subjects"]),
        "phishing": compare_text("phishing", mail, lambda: TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=80000,
                                                                         sublinear_tf=True, stop_words="english"), 0, ["spamassassin"]),
        "network": compare_network(),
        "web_parts": remove_parts(web),
    }
    results["data"] = {"web": web.groupby(["source", "label"]).size().reset_index(name="n").values.tolist(),
                       "phishing": mail.groupby(["source", "label"]).size().reset_index(name="n").values.tolist()}
    (data.MODELS / "experiments.json").write_text(json.dumps(results, indent=2, default=int))
    print(results["data"])
