"""Cost-efficiency of the gateway from the logged Phase 4 sessions (no new runs).

Per session (E1-E5, reps 90-92):
  * Stage 1 busy time: sum of logged inspection times (feature extraction +
    inference + decision) over the session, as a share of one core; also the
    busiest 1-s window.
  * Stage 2 busy time: device-hop open + re-encryption per message, same.
  * IPS efficiency (E3/E5): Stage 1 time spent per blocked connection and per
    1,000 attack packets kept off the broker (against the paired IDS run).
  * Bytes: benign payload size and uplink overhead per message.
These are processing-time budgets from the application timers. They are not
whole-process CPU measurements (Python parsing per packet, Mosquitto and the
kernel are not included), which were not logged.

Writes results/analysis/cost_efficiency.json.
"""
from __future__ import annotations

import csv
import gzip
import json
from collections import defaultdict
from pathlib import Path
from statistics import mean, median

ROOT = Path(__file__).resolve().parents[1]
GW = ROOT / "results" / "gateway"
REPS = (90, 91, 92)
RUNS = ("E1", "E2", "E3", "E4", "E5")
UPLINK_OVERHEAD_B = 4425  # ML-KEM-768 ct + ML-DSA-65 sig + nonce + tag (Section VI)


def session(run: str, rep: int) -> dict:
    d = GW / f"{run}_rep{rep}"
    meta = json.loads((d / "meta.json").read_text())
    dur_s = (meta["stop_wall_ns"] - meta["start_wall_ns"]) / 1e9
    insp, per_sec, blocks, verdicts, pkts = 0.0, defaultdict(float), 0, 0, 0
    with gzip.open(d / "firewall.jsonl.gz", "rt") as f:
        for line in f:
            e = json.loads(line)
            ev = e.get("event")
            if ev == "packet_parsed":
                pkts += 1
            elif ev == "verdict":
                verdicts += 1
                ms = (e.get("t_inspection_ns") or 0) / 1e6
                insp += ms
                per_sec[int(e["ts"])] += ms
            elif ev == "block_applied":
                blocks += 1
    s2, s2_sec, payload, msgs = 0.0, defaultdict(float), [], 0
    with open(d / "reencrypt_metrics.csv") as f:
        for r in csv.DictReader(f):
            ms = (int(r["t_reencrypt_ns"]) + int(r.get("t_device_open_ns") or 0)) / 1e6
            s2 += ms
            s2_sec[int(r["ts_unix_ns"]) // 10**9] += ms
            payload.append(int(r["payload_bytes"]))
            msgs += 1
    return {"duration_s": dur_s, "packets": pkts, "verdicts": verdicts, "blocks": blocks,
            "stage1_busy_ms": insp, "stage1_duty_pct": 100 * insp / 1000 / dur_s,
            "stage1_peak_1s_ms": max(per_sec.values(), default=0.0),
            "messages": msgs, "stage2_busy_ms": s2, "stage2_duty_pct": 100 * s2 / 1000 / dur_s,
            "stage2_peak_1s_ms": max(s2_sec.values(), default=0.0),
            "payload_median_B": median(payload) if payload else None}


def main() -> None:
    out: dict = {"sessions": {}, "runs": {}}
    for run in RUNS:
        rows = [session(run, r) for r in REPS]
        for r, row in zip(REPS, rows):
            out["sessions"][f"{run}_rep{r}"] = row
        out["runs"][run] = {k: mean(x[k] for x in rows) for k in rows[0] if rows[0][k] is not None}
        out["runs"][run]["stage1_peak_1s_ms"] = max(x["stage1_peak_1s_ms"] for x in rows)
        out["runs"][run]["stage2_peak_1s_ms"] = max(x["stage2_peak_1s_ms"] for x in rows)

    prev = json.loads((ROOT / "results/analysis/review_extras.json").read_text())["prevention"]
    eff = {}
    for ids, ips in (("E2", "E3"), ("E4", "E5")):
        p = prev[f"{ids}_vs_{ips}"]
        removed = p["total_ids"] - p["total_ips"]
        r = out["runs"][ips]
        eff[ips] = {"stage1_ms_per_block": r["stage1_busy_ms"] / r["blocks"],
                    "attack_pkts_removed": removed,
                    "stage1_ms_per_1000_removed": (1000 * r["stage1_busy_ms"] / removed) if removed else None}
    out["ips_efficiency"] = eff
    all_payload = [s["payload_median_B"] for s in out["sessions"].values()]
    pm = median(all_payload)
    out["bytes"] = {"payload_median_B": pm, "uplink_overhead_B": UPLINK_OVERHEAD_B,
                    "envelope_over_payload": (pm + UPLINK_OVERHEAD_B) / pm}
    (ROOT / "results/analysis/cost_efficiency.json").write_text(json.dumps(out, indent=1))
    for run, r in out["runs"].items():
        print(f"{run}: dur {r['duration_s']:.0f}s pkts {r['packets']:.0f} verdicts {r['verdicts']:.0f} "
              f"S1 {r['stage1_busy_ms']/1000:.1f}s ({r['stage1_duty_pct']:.2f}%, peak1s {r['stage1_peak_1s_ms']:.0f}ms) "
              f"S2 {r['stage2_busy_ms']/1000:.1f}s ({r['stage2_duty_pct']:.2f}%, peak1s {r['stage2_peak_1s_ms']:.0f}ms) "
              f"msgs {r['messages']:.0f} blocks {r['blocks']:.0f}")
    print(json.dumps(eff, indent=1), out["bytes"])


if __name__ == "__main__":
    main()
