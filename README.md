# SentinelAI

A small security operations centre that runs in the browser. Machine learning models detect web attacks, phishing and network intrusions. Each alert gets a CVSS score, the security goal at risk (confidentiality, integrity or availability) and a response. A risk engine then works out what a threat costs and which control is worth buying.

[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/faariahassan19/sentinel-ai-security/blob/main/notebooks/SentinelAI.ipynb)

![Dashboard](docs/dashboard.png)

## Results on unseen data

| Detector | Accuracy | Macro F1 | Harder test |
|---|---|---|---|
| Web attacks | 99.8% | 99.4% | New sources: 91.0% caught, 0.0% false alarms |
| Phishing and spam | 99.4% | 99.4% | New source: 46.7% caught, 4.4% false alarms |
| Network intrusion (5 classes) | 84.0% | 70.8% | Attack types never seen: 76.1% caught |

As a simple attack-or-not alarm, the network model catches 83.3% of attacks with 4.6% false alarms. Its scores move by a few points between scikit-learn versions (81% to 84% accuracy in testing).

"New sources" means the model was tested on a dataset it never trained on. That is much harder, and closer to real use.

## Run it

**Colab:** open the notebook above and choose *Runtime > Run all*. The last cell prints a public link to the app. No Kaggle key is needed.

**Your computer (Python 3.10 or newer):**

```bash
pip install -r requirements.txt
python -m sentinel.train   # downloads about 120 MB and trains in about two minutes
python app.py              # opens on http://127.0.0.1:7860
python -m pytest           # runs the tests
```

## What is inside

| Topic | Where to see it | Code |
|---|---|---|
| SQL injection, XSS, CVSS | Web firewall, Risk | `detect.py`, `risk.py` |
| Social engineering, usable security | Phishing (explains each decision) | `detect.py` |
| IDS and IPS, DDoS, amplification | Network and DDoS | `detect.py`, `risk.py` |
| SLE, ARO, ALE, cost-benefit | Risk | `risk.py` |
| RSA, Diffie-Hellman, ECB and CBC, passwords | Crypto lab | `crypto_lab.py` |
| DMZ, segmentation, firewall rules | Network design | `network.py` |
| CIA triad, incident response | Dashboard | `detect.py` |

## How it works

1. **Detect.** Web inputs and emails use TF-IDF with logistic regression. Network connections use a random forest. The web firewall also applies signature rules, because the AI alone misses some short attacks such as `1; DROP TABLE users`.
2. **Explain.** Each word or feature is removed in turn. The bigger the drop in the score, the more it mattered.
3. **Decide.** At 90% confidence or on a signature match, the alert is blocked (IPS). Below that, a person reviews it (IDS).
4. **Protect.** Incident reports are sealed with AES-256-CBC, HMAC-SHA256 and RSA-2048 (OAEP). Altered reports are refused.

## Choices that keep the scores honest

- Payloads and emails that differ only by numbers stay on one side of the train/test split.
- The `difficulty` column in NSL-KDD is dropped, because it was produced by other classifiers.
- The network alert threshold is set on validation data, never on the test set.
- Early web tests flagged long plain numbers as attacks. Numbers are now all replaced with 0, and raw SQL labelled "valid" in SQLiV3 is no longer used as a safe example. The final setup was chosen after seeing those test errors, so treat the new-source score as the fairer one.

## Limits

- Remote break-ins look like normal logins, and the network model misses most of them.
- The phishing data is mostly from 2008 or earlier, and its positive class mixes phishing with spam.
- NSL-KDD is a teaching dataset, not live traffic.
- CVSS rates vulnerabilities, not events. The scores for phishing, probes and intrusions are illustrative and used for ranking.
- The small-number RSA and Diffie-Hellman demos are for learning only.

This is a defensive teaching project. It never runs the payloads it scans.

## Data

| Dataset | Used for | Source |
|---|---|---|
| HttpParamsDataset | SQLi, XSS and other injection | [Morzeux on GitHub](https://github.com/Morzeux/HttpParamsDataset) |
| SQLiV3 | SQL injection | [Kaggle](https://www.kaggle.com/datasets/syedsaqlainhussain/sql-injection-dataset), via [GitHub copy](https://github.com/nidnogg/sqliv5-dataset) |
| CEAS-08, Nazario, SpamAssassin | Phishing and spam | Also in Kaggle's "Phishing Email Dataset", via [GitHub copy](https://github.com/rokibulroni/Phishing-Email-Dataset) |
| NSL-KDD | Network intrusion | [GitHub copy](https://github.com/defcom17/NSL_KDD) of the University of New Brunswick dataset |
| 10k most common passwords | Password check | [SecLists](https://github.com/danielmiessler/SecLists) |
