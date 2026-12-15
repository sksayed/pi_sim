"""Offline comparison of Stage 1 classifier candidates on the 32 live features.

Same data, columns, label cleaning and 70/30 stratified split (random_state=42)
as ml/train_lgbm.py. Each model is timed on single-row prediction, which is how
the firewall calls it (one verdict at a time), and on a batch of 10,000 rows.

Usage:  python ml/compare_models.py [--sample N] [--seeds 42,0,7,123,2024]
Writes: results/analysis/model_comparison.json (single run, seed 42) or
        results/analysis/model_comparison_seeds.json (mean and 95% CI over seeds)
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "CIC_IoMT_2024_WiFi_MQTT_test_notupdated.csv"
COLS = json.loads((ROOT / "firewall" / "feature_columns.json").read_text())


class LGBM:
    def __init__(self, n_classes, seed=42):
        self.seed = seed
        self.params = {"objective": "multiclass", "num_class": n_classes, "metric": "multi_logloss",
                       "learning_rate": 0.05, "num_leaves": 31, "verbose": -1, "seed": seed}

    def fit(self, X, y):
        Xt, Xv, yt, yv = train_test_split(X, y, test_size=0.1, random_state=self.seed, stratify=y)
        self.b = lgb.train(self.params, lgb.Dataset(Xt, label=yt), num_boost_round=100,
                           valid_sets=[lgb.Dataset(Xv, label=yv)],
                           callbacks=[lgb.early_stopping(10, verbose=False)])
        return self

    def predict(self, X):
        return self.b.predict(X).argmax(axis=1)


def size_mb(model) -> float | None:
    import pickle
    try:
        if isinstance(model, LGBM):
            return len(model.b.model_to_string().encode()) / 1e6
        return len(pickle.dumps(model)) / 1e6
    except Exception:
        return None


def evaluate(X, y, enc, sample: int, seed: int, with_size: bool) -> dict:
    """Split, subsample, train and score every candidate with one seed."""
    args = argparse.Namespace(sample=sample)
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.30, random_state=seed, stratify=y)
    if args.sample and args.sample < len(Xtr):
        idx = np.random.default_rng(0 if seed == 42 else seed).choice(len(Xtr), args.sample, replace=False)
        Xtr, ytr = Xtr[idx], ytr[idx]
    sc = StandardScaler().fit(Xtr)
    Xtr, Xte = sc.transform(Xtr), sc.transform(Xte)
    benign = int(np.where(enc.classes_ == "Benign")[0][0])
    print(f"train {len(Xtr):,}  test {len(Xte):,}  classes {len(enc.classes_)}", flush=True)

    models = {
        "LightGBM": LGBM(len(enc.classes_), seed),
        "Random Forest": RandomForestClassifier(n_estimators=100, n_jobs=-1, random_state=seed),
        "Extra Trees": ExtraTreesClassifier(n_estimators=100, n_jobs=-1, random_state=seed),
        "Random Forest (50 trees, depth 16)": RandomForestClassifier(n_estimators=50, max_depth=16, n_jobs=-1, random_state=seed),
        "Decision Tree": DecisionTreeClassifier(random_state=seed),
        "Decision Tree (depth 16)": DecisionTreeClassifier(max_depth=16, random_state=seed),
        "HistGradientBoosting": HistGradientBoostingClassifier(max_iter=100, random_state=seed),
        "MLP (64-32)": MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=30, random_state=seed),
    }
    out = {"n_train": int(len(Xtr)), "n_test": int(len(Xte)), "classes": enc.classes_.tolist(), "models": {}}
    rng = np.random.default_rng(1)
    single = Xte[rng.choice(len(Xte), 300, replace=False)]
    for name, m in models.items():
        t0 = time.perf_counter()
        m.fit(Xtr, ytr)
        train_s = time.perf_counter() - t0
        pred = m.predict(Xte)
        # single-row latency (n_jobs=1 to mimic one verdict)
        if hasattr(m, "n_jobs"):
            m.n_jobs = 1
        for r in single[:20]:
            m.predict(r[None, :])
        lat = []
        for r in single:
            t = time.perf_counter_ns()
            m.predict(r[None, :])
            lat.append((time.perf_counter_ns() - t) / 1e6)
        t = time.perf_counter()
        m.predict(Xte[:10000])
        batch_us = (time.perf_counter() - t) / 10000 * 1e6
        p, r, f, _ = precision_recall_fscore_support(yte, pred, average=None, zero_division=0)
        bin_true, bin_pred = yte != benign, pred != benign
        tp = int((bin_true & bin_pred).sum())
        fp = int((~bin_true & bin_pred).sum())
        fn = int((bin_true & ~bin_pred).sum())
        out["models"][name] = {
            "accuracy": float(accuracy_score(yte, pred)),
            "macro_f1": float(f1_score(yte, pred, average="macro")),
            "weighted_f1": float(f1_score(yte, pred, average="weighted")),
            "binary_attack_precision": tp / (tp + fp) if tp + fp else None,
            "binary_attack_recall": tp / (tp + fn) if tp + fn else None,
            "benign_f1": float(f[benign]),
            "per_class_f1": {c: float(x) for c, x in zip(enc.classes_, f)},
            "train_s": train_s,
            "single_row_ms_median": float(np.median(lat)),
            "single_row_ms_p95": float(np.percentile(lat, 95)),
            "batch_us_per_row": batch_us,
            "model_mb": size_mb(m) if with_size else None,
        }
        d = out["models"][name]
        print(f"{name:22s} acc {d['accuracy']:.4f}  macroF1 {d['macro_f1']:.4f}  binP {d['binary_attack_precision']:.4f} "
              f"binR {d['binary_attack_recall']:.4f}  1-row {d['single_row_ms_median']:.3f} ms  "
              f"seed {seed}  size {d['model_mb']}  train {train_s:.0f}s", flush=True)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=0, help="subsample training rows (0 = all)")
    ap.add_argument("--seeds", default="", help="comma-separated seeds; varies split, sample and model "
                    "seed and writes model_comparison_seeds.json with mean and 95%% CI")
    args = ap.parse_args()

    df = pd.read_csv(DATA, usecols=COLS + ["label"])
    y_raw = df["label"].str.replace(r"_(test|train)$", "", regex=True)
    # the CSV labels carry a capture index (e.g. TCP_IP-DoS-UDP_test6); match train_lgbm.py
    y_raw = y_raw.str.replace(r"_(test|train)\d*$", "", regex=True)
    enc = LabelEncoder()
    y = enc.fit_transform(y_raw)
    X = df[COLS].apply(pd.to_numeric, errors="coerce").fillna(0).values.astype(np.float32)
    if not args.seeds:
        out = evaluate(X, y, enc, args.sample, 42, True)
        (ROOT / "results" / "analysis" / "model_comparison.json").write_text(json.dumps(out, indent=1))
        return
    from scipy import stats
    seeds = [int(x) for x in args.seeds.split(",")]
    runs = {}
    for i, seed in enumerate(seeds):
        runs[seed] = evaluate(X, y, enc, args.sample, seed, i == 0)
        (ROOT / "results" / "analysis" / "model_comparison_seeds.partial.json").write_text(
            json.dumps({str(s): r for s, r in runs.items()}))
    keys =("accuracy", "macro_f1", "weighted_f1", "binary_attack_precision", "binary_attack_recall",
            "train_s", "single_row_ms_median")
    summary = {}
    for name in runs[seeds[0]]["models"]:
        summary[name] = {}
        for k in keys:
            v = np.array([runs[s]["models"][name][k] for s in seeds], dtype=float)
            half = float(stats.t.ppf(0.975, len(v) - 1) * v.std(ddof=1) / np.sqrt(len(v)))
            summary[name][k] = {"mean": float(v.mean()), "ci95": half, "values": v.tolist()}
        summary[name]["model_mb"] = runs[seeds[0]]["models"][name]["model_mb"]
    res = {"seeds": seeds, "sample": args.sample, "n_test": runs[seeds[0]]["n_test"],
           "summary": summary, "runs": {str(s): r for s, r in runs.items()}}
    (ROOT / "results" / "analysis" / "model_comparison_seeds.json").write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
