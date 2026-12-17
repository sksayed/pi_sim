#!/usr/bin/env python3
"""Draw the Phase 5 (live, reps 93-95) figures for paper/journal/main.tex.

Reads results/analysis/phase5.json (written by experiments/phase5_analysis.py)
and writes paper/journal/figures/fig_context_live.png: the admission-context
risk mix of the messages the cloud accepted in P1-P5N, by address role.
It changes no result file.

    python scripts/make_phase5_figs.py
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "results" / "analysis" / "phase5.json"
FIG = ROOT / "paper" / "journal" / "figures"

RUNS = (("P1", "P1 (E1)"), ("P2", "P2 (E2, IDS)"), ("P3", "P3 (E3, esc.)"),
        ("P4", "P4 (E4, IDS)"), ("P5", "P5 (E5, esc.)"), ("P5N", "P5N (unprot.)"))
COLS = {"clear": "#9ae6b4", "watch": "#f6e05e", "hostile": "#c53030", "unknown": "#a0aec0"}


def main() -> None:
    ctx = json.loads(SRC.read_text())["context"]
    fig, ax = plt.subplots(figsize=(3.5, 1.7))
    labels, seen = [], set()
    for i, (run, name) in enumerate(RUNS):
        stats = ctx[run]["stats"]
        roles = [k for k in stats if isinstance(stats[k], dict) and "clear_share" in stats[k]]
        if len(roles) != 1:
            raise SystemExit(f"{run}: expected one address role with messages, found {roles}")
        role = roles[0]
        s = stats[role]
        left = 0.0
        for k in ("clear", "watch", "hostile", "unknown"):
            w = s[f"{k}_share"]["mean"]
            if w > 0:
                ax.barh(i, w, left=left, color=COLS[k], edgecolor="white", lw=0.3,
                        label=k if k not in seen else None)
                seen.add(k)
            left += w
        if abs(left - 1.0) > 0.01:
            raise SystemExit(f"{run}: shares sum to {left:.3f}, not 1")
        kind = "shared" if role.startswith("shared") else "benign-only"
        labels.append(f"{name} {kind} (n={s['n']['mean']:.0f})")
    ax.set_yticks(range(len(labels)))
    ax.set_yticklabels(labels, fontsize=5.5)
    ax.invert_yaxis()
    ax.set_xlim(0, 1)
    ax.tick_params(axis="x", labelsize=6)
    ax.set_xlabel("Share of accepted messages (mean of three runs)", fontsize=6)
    ax.legend(fontsize=5.5, frameon=False, ncol=3, loc="lower center", bbox_to_anchor=(0.4, 1.0))
    fig.tight_layout()
    out = FIG / "fig_context_live.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
