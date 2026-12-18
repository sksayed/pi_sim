#!/usr/bin/env python3
"""Gateway resource use in the Phase 5 attack and attribution runs (P1-P5N, G0, G3).

experiments/phase5_analysis.py reports resources only for the benign stage
ablation (I0, A0-A3). The monitor also ran in every P and G session, so this
script applies the same per-session summary (phase5_analysis.resources_session)
to those runs and subtracts the idle baseline (I0) of the same repetition, as
phase5_analysis does for A0-A3. It reads only result files.

    python experiments/phase5_attack_resources.py [--reps 93 94 95]
Writes: results/analysis/phase5_attack_resources.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import phase5_analysis as p5

ROOT = Path(__file__).resolve().parents[1]
RUNS = ("P1", "P2", "P3", "P4", "P5", "P5N", "G0", "G3")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, nargs="+", default=[93, 94, 95])
    args = ap.parse_args()
    idle = {rep: p5.resources_session(gw) for rep, gw, _ in p5.session_dirs("I0", args.reps)}
    out = {}
    for run in RUNS:
        per = {}
        for rep, gw, _ in p5.session_dirs(run, args.reps):
            r = p5.resources_session(gw)
            i = idle.get(rep)
            diff = lambda *k: (p5.g(r, *k) - p5.g(i, *k)                          # noqa: E731
                               if i and None not in (p5.g(r, *k), p5.g(i, *k)) else None)
            r["above_idle"] = {"cpu_excl_monitor_pct_mean": diff("cpu_excl_monitor_pct", "mean"),
                               "cpu_excl_monitor_pct_p95": diff("cpu_excl_monitor_pct", "p95"),
                               "mem_used_mb_mean": diff("mem_used_mb", "mean")}
            per[rep] = r
        out[run] = {"reps": sorted(per), "stats": p5.agg(list(per.values())), "per_rep": per}
    dst = ROOT / "results" / "analysis" / "phase5_attack_resources.json"
    dst.write_text(json.dumps(out, indent=1, default=str) + "\n")
    print(f"wrote {dst}")
    for run, d in out.items():
        s = d["stats"]
        f = lambda *k: p5.g(s, *k)                                                 # noqa: E731
        print(f"{run:4s} cpu {f('cpu_excl_monitor_pct', 'mean', 'mean'):.2f} p95 {f('cpu_excl_monitor_pct', 'p95', 'mean'):.2f}"
              f" (max p95 {f('cpu_excl_monitor_pct', 'p95', 'max'):.2f})"
              f" above-idle {f('above_idle', 'cpu_excl_monitor_pct_mean', 'mean'):.2f}"
              f" mem+ {f('above_idle', 'mem_used_mb_mean', 'mean'):.0f}"
              f" MHz {f('cpu_mhz_mean', 'mean'):.0f}"
              f" nfq peak {f('nfqueue', 'backlog_peak_sampled', 'max')} drops {f('nfqueue', 'dropped', 'max')}"
              f" uplink peak {f('uplink', 'queue_peak_sampled', 'max')} drops {f('uplink', 'dropped', 'max')}"
              f" temp max {f('temp_c_max', 'max')} throttled {f('throttled_during', 'max')}")


if __name__ == "__main__":
    main()
