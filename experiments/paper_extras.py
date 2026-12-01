"""Extra numbers for the journal paper: per-family detection, per-repetition
values, and Wilson intervals, for Phase 4 reps 90-92.

Usage:  python experiments/paper_extras.py
Writes: results/analysis/paper_extras.json
"""
from __future__ import annotations

import json
import math
from collections import defaultdict

import analyze
import block_effect
from analyze import RESULTS, Labeller, _events

REPS = (90, 91, 92)
GROUPS = {"IDS": ("E2", "E4"), "IPS": ("E3", "E5")}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def families(run: str, rep: int) -> dict:
    name = f"{run}_rep{rep}"
    gw, cl = RESULTS / "gateway" / name, RESULTS / "client" / name
    gmeta = json.loads((gw / "meta.json").read_text())
    cmeta = json.loads((cl / "meta.json").read_text())
    label = Labeller(cmeta, gmeta, cl, float(gmeta["fw_settings"].get("FW_FLOW_TIMEOUT_S", 10)))
    attack_names = {w[0] for w in label.windows}
    fam = defaultdict(lambda: {"verdicts": 0, "flagged": 0, "conns": set(), "flagged_conns": set()})
    for ev in _events(gw):
        if ev.get("event") != "verdict":
            continue
        c = (ev["client_ip"], ev["client_port"], ev["flow_proto"])
        src = label(*c, ev["nfqueue_first_wall_ns"])
        if src not in attack_names:
            continue
        f = fam[src]
        f["verdicts"] += 1
        f["conns"].add(c)
        if ev["verdict"] == "ATTACK":
            f["flagged"] += 1
            f["flagged_conns"].add(c)
    return {k: {"verdicts": v["verdicts"], "flagged": v["flagged"],
                "conns": len(v["conns"]), "flagged_conns": len(v["flagged_conns"])}
            for k, v in fam.items()}


def main() -> None:
    out: dict = {"family": {}, "per_rep": [], "wilson": {}}
    for g, runs in GROUPS.items():
        tot = defaultdict(lambda: defaultdict(int))
        for run in runs:
            for rep in REPS:
                for k, v in families(run, rep).items():
                    for m, x in v.items():
                        tot[k][m] += x
        out["family"][g] = {k: dict(v) for k, v in sorted(tot.items())}
    for run in ("E2", "E3", "E4", "E5"):
        for rep in REPS:
            r = analyze.analyze_session(f"{run}_rep{rep}")
            row = {"run": run, "rep": rep, **{k: r["detection"].get(k) for k in ("precision", "recall", "f1")}}
            if run in block_effect.RUNS:
                s = block_effect.session(f"{run}_rep{rep}")
                fam = s["families"].values()
                row.update(conns=sum(f["conns"] for f in fam), blocked=sum(f["blocked"] for f in fam),
                           effective=sum(f["effective"] for f in fam))
            out["per_rep"].append(row)
    be = json.loads((RESULTS / "analysis" / "block_effect.json").read_text())
    for run in block_effect.RUNS:
        t = be[run]["total"]
        for key in ("blocked", "effective"):
            out["wilson"][f"{run}_{key}"] = [t[key], t["conns"], *wilson(t[key], t["conns"])]
    out["wilson"]["E5_benign_blocked"] = [0, 12, *wilson(0, 12)]
    out["wilson"]["E5_benign_flagged_verdicts"] = [10, 1797, *wilson(10, 1797)]
    out["wilson"]["delivery_stage2"] = [17038, 17043, *wilson(17038, 17043)]
    (RESULTS / "analysis" / "paper_extras.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
