"""Detection-to-block latency breakdown of the effective blocks in the IPS runs.

Uses the same session loader and the same definition of an effective block as
novel_extras.py (prevention): an attack connection that was blocked and had at
least one later packet dropped. For each such connection:

  to_first_attack  first packet -> first attack verdict
  to_block         first attack verdict -> block applied (the K-th consecutive
                   attack verdict)
  total            first packet -> block applied (time to effective block)
  inspection       logged arrival-to-verdict time of each verdict on it

Usage:  cd experiments && python latency_breakdown.py
Writes: results/analysis/latency_breakdown.json
"""
from __future__ import annotations

import json
from collections import defaultdict

import numpy as np

from analyze import RESULTS
from review_extras import sessions


def pct(a, q):
    return float(np.percentile(a, q)) if len(a) else None


def main() -> None:
    out = {}
    for run in ("E3", "E5"):
        first_att, to_block, total, insp, n_verdicts = [], [], [], [], []
        for s in sessions(run):
            drops = defaultdict(int)
            for src in (s.cb_drop, s.cb_drop_b2c):
                for c, n in src.items():
                    drops[c] += n
            for c, n in s.ipt_drop.items():
                if c[2] == 6:
                    drops[c] += n
            by_conn = defaultdict(list)
            for v in s.verdicts:
                by_conn[v["conn"]].append(v)
            for c, src in s.conn_label.items():
                if s.kind(src) != "attack" or c not in s.blocks or drops[c] == 0:
                    continue
                vs = [v for v in by_conn[c] if v["ts"] <= s.blocks[c] + 1e-6]
                att = [v["ts"] for v in vs if v["verdict"] == "ATTACK"]
                if not att:
                    continue
                t0 = s.first_ts[c]
                first_att.append(att[0] - t0)
                to_block.append(s.blocks[c] - att[0])
                total.append(s.blocks[c] - t0)
                n_verdicts.append(len(vs))
                insp += [v["insp"] / 1e6 for v in vs if v["insp"]]
        out[run] = {
            "effective_blocks": len(total),
            "first_packet_to_first_attack_verdict_ms": {"median": pct(first_att, 50) * 1e3, "p95": pct(first_att, 95) * 1e3},
            "first_attack_verdict_to_block_ms": {"median": pct(to_block, 50) * 1e3, "p95": pct(to_block, 95) * 1e3},
            "first_packet_to_block_ms": {"median": pct(total, 50) * 1e3, "p95": pct(total, 95) * 1e3},
            "inspection_per_verdict_ms": {"median": pct(insp, 50), "p95": pct(insp, 95), "n": len(insp)},
            "verdicts_up_to_block_median": pct(n_verdicts, 50),
        }
    (RESULTS / "analysis" / "latency_breakdown.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
