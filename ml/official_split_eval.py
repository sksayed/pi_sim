"""Offline CICIoMT2024 evaluation in the class schemes used by published work.

Two parts, both written to results/analysis/ciciomt_official_split.json:

1. official: LightGBM with the configuration of ml/train_lgbm.py (learning rate
   0.05, 31 leaves, at most 100 rounds, early stopping on a 10% stratified
   validation slice, StandardScaler), trained on the released WiFi/MQTT *train*
   partition and tested on the released *test* partition. Run once with the 32
   live-reproducible features and once with all 45 dataset features.
2. deployed_random_split: the deployed firewall model on its own held-out 30%
   of the test file (70/30 stratified, random_state 42, as in train_lgbm.py).

Labels: the released files append a capture index to some classes
(TCP_IP-DDoS-UDP1_test, ..._UDP8_train). The index is removed, which gives the
19-class scheme of the dataset paper (benign + 18 attacks). Predictions are
also grouped into its 6-class and binary schemes.

Usage:
  python ml/official_split_eval.py --train <train.csv> --test <test.csv>
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ml"))
from live_segments import cic_features  # noqa: E402

LIVE = json.loads((ROOT / "firewall" / "feature_columns.json").read_text())
ALL = list(cic_features.CIC_COLUMNS)
OUT = ROOT / "results" / "analysis" / "ciciomt_official_split.json"


def to19(label: str) -> str:
    """Drop the _train/_test suffix and the capture index."""
    return re.sub(r"\d+$", "", re.sub(r"_(train|test)$", "", label))


def to6(name: str) -> str:
    if name == "Benign":
        return "Benign"
    if name.startswith("ARP"):
        return "Spoofing"
    if name.startswith("Recon"):
        return "Recon"
    if name.startswith("MQTT"):
        return "MQTT"
    return "DDoS" if "DDoS" in name else "DoS"


def to2(name: str) -> str:
    return "Benign" if name == "Benign" else "Attack"


def scores(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    out = {}
    for scheme, f in (("19", lambda n: n), ("6", to6), ("2", to2)):
        a = np.array([f(n) for n in y_true])
        b = np.array([f(n) for n in y_pred])
        p, r, f1, _ = precision_recall_fscore_support(a, b, average="macro", zero_division=0)
        _, _, wf1, _ = precision_recall_fscore_support(a, b, average="weighted", zero_division=0)
        labs = sorted(set(a))
        _, rc, fc, sup = precision_recall_fscore_support(a, b, labels=labs, zero_division=0)
        out[scheme] = {
            "accuracy": float(accuracy_score(a, b)),
            "macro_precision": float(p), "macro_recall": float(r),
            "macro_f1": float(f1), "weighted_f1": float(wf1),
            "per_class": {l: {"recall": float(x), "f1": float(z), "support": int(s)}
                          for l, x, z, s in zip(labs, rc, fc, sup)},
        }
    return out


def load(path: Path, cols: list[str]) -> tuple[np.ndarray, np.ndarray]:
    df = pd.read_csv(path, usecols=cols + ["label"])
    X = df[cols].apply(pd.to_numeric, errors="coerce").fillna(0).to_numpy(np.float32)
    y = df["label"].astype(str).map(to19).to_numpy()
    return X, y


def official(train: Path, test: Path, cols: list[str]) -> dict:
    Xtr, ytr_s = load(train, cols)
    Xte, yte_s = load(test, cols)
    enc = LabelEncoder().fit(np.concatenate([ytr_s, yte_s]))
    ytr, yte = enc.transform(ytr_s), enc.transform(yte_s)
    sc = StandardScaler().fit(Xtr)
    Xtr, Xte = sc.transform(Xtr), sc.transform(Xte)
    X_t, X_v, y_t, y_v = train_test_split(Xtr, ytr, test_size=0.1, random_state=42, stratify=ytr)
    del Xtr
    params = {"objective": "multiclass", "num_class": len(enc.classes_), "metric": "multi_logloss",
              "learning_rate": 0.05, "num_leaves": 31, "verbose": -1}
    t0 = time.perf_counter()
    dt = lgb.Dataset(X_t, label=y_t)
    model = lgb.train(params, dt, num_boost_round=100,
                      valid_sets=[lgb.Dataset(X_v, label=y_v, reference=dt)],
                      callbacks=[lgb.early_stopping(10, verbose=False)])
    train_s = time.perf_counter() - t0
    pred = model.predict(Xte).argmax(axis=1)
    res = scores(enc.classes_[yte], enc.classes_[pred])
    res.update({"n_features": len(cols), "n_train": int(len(ytr)), "n_test": int(len(yte)),
                "classes": enc.classes_.tolist(), "train_s": train_s,
                "best_iteration": int(model.best_iteration or model.current_iteration())})
    return res


def deployed_random_split() -> dict:
    data = ROOT / "data" / "CIC_IoMT_2024_WiFi_MQTT_test_notupdated.csv"
    df = pd.read_csv(data, usecols=LIVE + ["label"])
    X = df[LIVE].apply(pd.to_numeric, errors="coerce").fillna(0)
    # 21-class labels exactly as train_lgbm.py builds them (capture index kept)
    y21 = df["label"].astype(str).str.replace(r"_(test|train)$", "", regex=True)
    le = joblib.load(ROOT / "firewall" / "label_encoder.pkl")
    y = le.transform(y21)
    _, Xte, _, yte = train_test_split(X, y, test_size=0.30, random_state=42, stratify=y)
    sc = joblib.load(ROOT / "firewall" / "standard_scaler.pkl")
    bst = lgb.Booster(model_file=str(ROOT / "firewall" / "lightgbm_model.txt"))
    pred = bst.predict(sc.transform(Xte.to_numpy())).argmax(axis=1)
    names = np.array(le.classes_)
    t21, p21 = names[yte], names[pred]
    res = scores(np.array([to19(n) for n in t21]), np.array([to19(n) for n in p21]))
    p, r, f1, _ = precision_recall_fscore_support(t21, p21, average="macro", zero_division=0)
    res["21"] = {"accuracy": float(accuracy_score(t21, p21)), "macro_precision": float(p),
                 "macro_recall": float(r), "macro_f1": float(f1)}
    res["n_test"] = int(len(yte))
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", type=Path, required=True)
    ap.add_argument("--test", type=Path, required=True)
    args = ap.parse_args()
    out = {"deployed_random_split": deployed_random_split()}
    print("deployed (random 70/30):", {k: round(v["accuracy"], 4) for k, v in out["deployed_random_split"].items()
                                       if isinstance(v, dict) and "accuracy" in v}, flush=True)
    for name, cols in (("live32", LIVE), ("all45", ALL)):
        r = official(args.train, args.test, cols)
        out[f"official_{name}"] = r
        print(name, {s: (round(r[s]["accuracy"], 4), round(r[s]["macro_f1"], 4)) for s in ("19", "6", "2")},
              f"train {r['train_s']:.0f}s, {r['best_iteration']} rounds", flush=True)
        OUT.write_text(json.dumps(out, indent=1))
    OUT.write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
