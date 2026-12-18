"""Live-evaluation figures for the journal paper: delay segments and time to block.

Reads Phase 4 reps 90-92 (results/gateway, results/client, results/cloud).
Writes paper/journal/figures/fig_delay_cdf.png and fig_time_to_block.png.
"""
import json
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments"))
import block_effect  # noqa: E402

OUT = ROOT / "paper/journal/figures"
REPS = (90, 91, 92)
BLUE, ORANGE, PURPLE = "#2b6cb0", "#c05621", "#6b46c1"
plt.rcParams.update({"font.size": 8, "axes.grid": True, "grid.alpha": 0.3})


def delay_segments() -> dict:
    wins = []
    for rep in REPS:
        for i in range(1, 6):
            m = json.loads((ROOT / f"results/gateway/E{i}_rep{rep}/meta.json").read_text())
            wins.append((m["start_wall_ns"], m["stop_wall_ns"] + 10e9))
    seg1, seg2, tot = [], [], []
    for line in open(ROOT / "results/cloud/uplink.jsonl"):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        t = e.get("t_cloud_ns")
        if e.get("event") != "accept" or t is None or not any(a <= t <= b for a, b in wins):
            continue
        pub = e["t_publish_ns"] + e["client_clock_offset_ns"]
        cloud = t + e["cloud_clock_offset_ns"]
        seg1.append((e["t_gateway_recv_ns"] - pub) / 1e6)
        seg2.append((cloud - e["t_gateway_recv_ns"]) / 1e6)
        tot.append(e["t_e2e_ns"] / 1e6)
    return {"Device to gateway": np.array(seg1), "Gateway to receiver": np.array(seg2),
            "Publish to accept": np.array(tot)}


def fig_delay() -> None:
    d = delay_segments()
    fig, ax = plt.subplots(figsize=(3.5, 2.4))
    for (name, v), c in zip(d.items(), (BLUE, ORANGE, PURPLE)):
        x = np.sort(v)
        ax.plot(x, np.arange(1, len(x) + 1) / len(x), color=c, lw=1.6, label=f"{name} (median {np.median(v):.1f} ms)")
    ax.set_xlim(0, 150)
    ax.set_xlabel("Delay (ms)")
    ax.set_ylabel("Cumulative share of messages")
    ax.legend(loc="center right", fontsize=6, frameon=False, bbox_to_anchor=(1.0, 0.3))
    fig.tight_layout()
    fig.savefig(OUT / "fig_delay_cdf.png", dpi=300)
    print({k: round(float(np.median(v)), 2) for k, v in d.items()}, len(next(iter(d.values()))))


def fig_ttb() -> None:
    pooled: dict[str, list] = {}
    for run in block_effect.RUNS:
        for rep in REPS:
            for fam, v in block_effect.session(f"{run}_rep{rep}")["families"].items():
                pooled.setdefault(fam, []).extend(v["ttb"])
    names = {"udp_flood": "UDP flood", "udp_flood_ddos": "UDP flood (5 threads)", "flood": "Publish flood",
             "malformed": "Malformed payload", "connect_flood_ddos": "Connect flood (5 threads)",
             "connect_flood": "Connect flood (serial)"}
    order = [k for k in names if pooled.get(k)]
    order.sort(key=lambda k: np.median(pooled[k]))
    fig, ax = plt.subplots(figsize=(3.5, 2.5))
    data = [pooled[k] for k in order]
    rng = np.random.default_rng(0)
    for i, v in enumerate(data, start=1):
        ax.scatter(v, i + rng.uniform(-0.18, 0.18, len(v)), s=5, color=BLUE, alpha=0.35, linewidths=0)
        ax.plot([np.median(v)] * 2, [i - 0.3, i + 0.3], color=ORANGE, lw=1.8)
    ax.set_yticks(range(1, len(order) + 1))
    ax.set_yticklabels([f"{names[k]} (n={len(pooled[k])})" for k in order], fontsize=6)
    ax.set_xscale("log")
    ax.set_xlabel("Time from first packet to block (s)")
    fig.tight_layout()
    fig.savefig(OUT / "fig_time_to_block.png", dpi=300)
    print({k: round(float(np.median(pooled[k])), 3) for k in order})


if __name__ == "__main__":
    fig_delay()
    fig_ttb()
