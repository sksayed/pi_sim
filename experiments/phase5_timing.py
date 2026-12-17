#!/usr/bin/env python3
"""Pooled Stage 1 / Stage 2 timings of the Phase 5 sessions, by CPU clock.

Reads only result files and writes results/analysis/phase5_timing.json, the
source of the second-campaign timing numbers in paper/journal/main.tex.

- Inspection: firewall.jsonl.gz "verdict" events with a nonzero t_inspection_ns
  (packet-triggered verdicts; idle-reaper verdicts carry none), runs with Stage 1.
- Stage 2: reencrypt_metrics.csv rows with both t_device_open_ns and
  t_reencrypt_ns, runs with Stage 2.
- Clock: each verdict or message is joined to the first 1 Hz resources.csv row
  at or after its timestamp (the last row if none), using cpu_mhz.

    python experiments/phase5_timing.py [--reps 93 94 95]
"""
from __future__ import annotations

import argparse
import bisect
import csv
import gzip
import json
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAGE1_RUNS = ("A1", "A3", "P1", "P2", "P3", "P4", "P5", "P5N", "G0", "G3")
STAGE2_RUNS = ("A2", "A3", "P1", "P2", "P3", "P4", "P5", "P5N", "G0", "G3")
BINS = (("<=800", 0, 800), ("800-1200", 800, 1200), (">1200", 1200, 10_000))


def clock_bin(mhz: float) -> str:
    for name, lo, hi in BINS:
        if lo < mhz <= hi or (lo == 0 and mhz <= hi):
            return name
    raise ValueError(mhz)


def clock_lookup(session: Path):
    rows = list(csv.DictReader(open(session / "resources.csv")))
    ts = [int(r["t_ns"]) / 1e9 for r in rows]
    mhz = [float(r["cpu_mhz"]) for r in rows]

    def at(t: float) -> float:
        return mhz[min(bisect.bisect_left(ts, t), len(ts) - 1)]
    return at


def summary(values: list[float]) -> dict:
    v = sorted(values)
    return {"n": len(v), "median_ms": statistics.median(v), "p95_ms": v[int(0.95 * len(v))]} if v else {"n": 0}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, nargs="+", default=[93, 94, 95])
    args = ap.parse_args()
    gw = ROOT / "results" / "gateway"

    insp, insp_bins = [], {b[0]: [] for b in BINS}
    for run in STAGE1_RUNS:
        for rep in args.reps:
            s = gw / f"{run}_rep{rep}"
            at = clock_lookup(s)
            for line in gzip.open(s / "firewall.jsonl.gz", "rt"):
                if '"event":"verdict"' not in line:
                    continue
                e = json.loads(line)
                if not e.get("t_inspection_ns"):
                    continue
                ms = e["t_inspection_ns"] / 1e6
                insp.append(ms)
                insp_bins[clock_bin(at(e["ts"]))].append(ms)

    opn, enc = [], []
    opn_bins, enc_bins = {b[0]: [] for b in BINS}, {b[0]: [] for b in BINS}
    for run in STAGE2_RUNS:
        for rep in args.reps:
            s = gw / f"{run}_rep{rep}"
            at = clock_lookup(s)
            for r in csv.DictReader(open(s / "reencrypt_metrics.csv")):
                if not (r.get("t_device_open_ns") and r.get("t_reencrypt_ns")):
                    continue
                o, c = int(r["t_device_open_ns"]) / 1e6, int(r["t_reencrypt_ns"]) / 1e6
                b = clock_bin(at(int(r["ts_unix_ns"]) / 1e9))
                opn.append(o); enc.append(c)
                opn_bins[b].append(o); enc_bins[b].append(c)

    out = {
        "reps": args.reps,
        "stage1_runs": STAGE1_RUNS, "stage2_runs": STAGE2_RUNS,
        "inspection_packet_triggered": summary(insp),
        "device_open": summary(opn),
        "reencrypt": summary(enc),
        "by_clock_mhz": {b: {"inspection": summary(insp_bins[b]), "device_open": summary(opn_bins[b]),
                             "reencrypt": summary(enc_bins[b])} for b, _, _ in BINS},
    }
    dst = ROOT / "results" / "analysis" / "phase5_timing.json"
    dst.write_text(json.dumps(out, indent=1) + "\n")
    print(f"wrote {dst}")
    for k in ("inspection_packet_triggered", "device_open", "reencrypt"):
        print(k, {kk: round(v, 3) if isinstance(v, float) else v for kk, v in out[k].items()})
    for b, d in out["by_clock_mhz"].items():
        print(b, {k: round(v["median_ms"], 2) for k, v in d.items()}, "n", d["inspection"]["n"], d["reencrypt"]["n"])


if __name__ == "__main__":
    main()
