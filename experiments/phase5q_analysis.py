#!/usr/bin/env python3
"""Block Q of Phase 5 (reps 96-98): per-connection controls and a benign reconnection.

  X3, X5   P3 and P5 without escalation: per-connection IPS in the second campaign's
           setup. Escalation effect within that setup: P3 vs X3, P5 vs X5, P5N vs X5
           (P runs from reps 93-95). Per-connection effect: X3 vs P2, X5 vs P4.
  Q5, Q5N  P5 and P5N in which Pi A's steady publisher disconnects once
           (plan.RECONNECT_AT_S after it starts) and reconnects. Every attempt binds
           a logged client port, so refused attempts are labelled benign. Per session:
           when the publisher disconnected, its attempts, whether and when one
           succeeded, the attempts escalation refused, its failed publishes after the
           disconnect, and its readings the receiver accepted after the disconnect.

Reuses experiments/phase5_analysis.py (same session filter: phase5_check must pass)
and does not change its output for reps 93-95.

Usage:  python experiments/phase5q_analysis.py [--reps 96 97 98] [--ref-reps 93 94 95]
        python experiments/phase5q_analysis.py --reps 901 --tag dry
Writes: results/analysis/phase5q[_<tag>].json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import phase5_analysis as p5
import plan
from analyze import RESULTS, _read_csv
from review_extras import Session

STEADY = "pi1-steady"
STEADY_INTERVAL_S = 2.0     # benign_steady_client default PUBLISH_INTERVAL (client_runner does not set it)


def reconnection(s: Session, esc_drop: dict, escalated: list) -> dict:
    """What happened to the steady publisher's planned reconnection (gateway clock)."""
    cmeta = json.loads((s.cl / "meta.json").read_text())
    off = float(cmeta.get("clock_offset_s", 0.0))
    ip = s.gmeta.get("client_ip") or cmeta.get("client_ip")
    start = s.gmeta["start_wall_ns"] / 1e9
    conns = _read_csv(s.cl / "benign_conns.csv")
    tries = [(int(r["ts_unix_ns"]) / 1e9 + off, int(r["local_port"])) for r in conns
             if r["client"] == "steady-reconnect"]
    if not tries:
        return {"attempts": 0}
    t_disc = tries[0][0]
    ports = {p for _, p in tries}
    ok = sorted(int(r["ts_unix_ns"]) / 1e9 + off for r in conns
                if r["client"] == "steady" and r["local_port"].isdigit() and int(r["local_port"]) in ports)
    refused = [p for _, p in tries if esc_drop.get((ip, p, 6), 0) > 0]
    blocked = [p for _, p in tries if (ip, p, 6) in s.blocks]
    sends = [r for r in _read_csv(s.cl / "benign_sends.csv") if r["device_id"] == STEADY]
    after = [r for r in sends if int(r["ts_unix_ns"]) / 1e9 + off >= t_disc]
    last_seq_before = max((int(r["seq"]) for r in sends if int(r["ts_unix_ns"]) / 1e9 + off < t_disc), default=-1)
    accepted_after = sum(1 for r in p5.uploads(s.gw) if r.get("device_id") == STEADY and r.get("ok")
                         and not r.get("duplicate") and r.get("seq") is not None and int(r["seq"]) > last_seq_before)
    # Pi A stops its benign clients DRAIN_S before its stop_wall_ns (gateway clock: + offset).
    # While attempts fail, each loop takes the 5 s connect timeout plus the 2 s interval, so
    # publish counts depend on the retry rhythm; the outage is the readings accepted against
    # those expected at one per 2 s, the first at the disconnect.
    stop = cmeta.get("stop_wall_ns")
    end = stop / 1e9 - plan.DRAIN_S + off if stop else None
    left = (end - t_disc) if end else None
    t_esc = min((ts for e_ip, ts in escalated if e_ip == ip), default=None)
    return {"disconnect_after_s": round(t_disc - start, 1), "attempts": len(tries),
            "address_escalated_before_disconnect": t_esc is not None and t_esc < t_disc,
            "reconnected": bool(ok), "reconnect_after_s": round(ok[0] - t_disc, 2) if ok else None,
            "attempts_refused_by_escalation": len(refused), "attempts_blocked": len(blocked),
            "attempts_failed_other": len(tries) - len(refused) - (1 if ok else 0),
            "publishes_after_disconnect": len(after),
            "publishes_failed_after_disconnect": sum(1 for r in after if r.get("rc") != "0"),
            "readings_accepted_after_disconnect": accepted_after,
            "readings_expected_after_disconnect": int(left // STEADY_INTERVAL_S) + 1 if left else None,
            "client_time_left_after_disconnect_s": round(left, 1) if left else None}


def run_stats(run: str, reps) -> dict:
    per = {}
    for rep, gw, _ in p5.session_dirs(run, reps):
        s = Session(gw.name)
        r = p5.enforcement_session(s)
        if plan.RUNS[run].get("reconnect_at_s"):
            r["reconnection"] = reconnection(s, *p5.escalation_events(s))
        per[rep] = r
    flat = [{k: v for k, v in r.items() if k not in ("escalations", "reconnection")} for r in per.values()]
    out = {"reps": sorted(per), "per_rep": per, "stats": p5.agg(flat)}
    rc = [r["reconnection"] for r in per.values() if r.get("reconnection", {}).get("attempts")]
    if rc:
        out["reconnection_stats"] = p5.agg([{k: (float(v) if isinstance(v, bool) else v)
                                             for k, v in r.items()} for r in rc])
    return out


def compare(out: dict, base: str, other: str) -> dict:
    row = {}
    for key, sfx in (("attack_pkts_admitted", ""), ("attack_pkts_admitted_excl_udp_floods", "_excl_udp_floods")):
        a = (out[base]["stats"].get(key) or {}).get("mean")
        b = (out[other]["stats"].get(key) or {}).get("mean")
        row |= {f"{base}_mean{sfx}": a, f"{other}_mean{sfx}": b,
                f"reduction{sfx}": (1 - b / a) if a and b is not None else None}
    return row


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reps", type=int, nargs="+", default=list(plan.PHASE5Q_REPS))
    ap.add_argument("--ref-reps", type=int, nargs="+", default=list(plan.PHASE5_REPS))
    ap.add_argument("--tag", default="")
    args = ap.parse_args()
    out = {run: run_stats(run, args.reps) for run in plan.PHASE5Q_RUNS}
    for run in ("P2", "P3", "P4", "P5", "P5N"):
        out[run] = run_stats(run, args.ref_reps)
    # Only Q5/Q5N vs X5 lie within one block; every comparison with a P run sets reps
    # 93-95 against 96-98 (other day, other network) and is descriptive.
    out["comparisons"] = {
        "X3_vs_P2 (per-connection vs IDS)": compare(out, "P2", "X3"),
        "X5_vs_P4 (per-connection vs IDS)": compare(out, "P4", "X5"),
        "P3_vs_X3 (escalation vs per-connection)": compare(out, "X3", "P3"),
        "P5_vs_X5 (escalation vs per-connection)": compare(out, "X5", "P5"),
        "P5N_vs_X5 (escalation vs per-connection)": compare(out, "X5", "P5N"),
        "Q5_vs_X5": compare(out, "X5", "Q5"),
        "Q5N_vs_X5": compare(out, "X5", "Q5N"),
    }
    out["reps"], out["ref_reps"] = args.reps, args.ref_reps
    missing = [f"{r} rep {rep}" for r in plan.PHASE5Q_RUNS for rep in args.reps
               if rep not in out[r]["reps"]]
    out["missing"] = missing
    dst = RESULTS / "analysis" / f"phase5q{'_' + args.tag if args.tag else ''}.json"
    dst.write_text(json.dumps(out, indent=1, default=str) + "\n")
    print(f"wrote {dst}" + (f"; MISSING {missing}" if missing else ""))
    for run in plan.PHASE5Q_RUNS:
        st = out[run]["stats"]
        print(f"{run:4s} reps {out[run]['reps']}  admitted {p5.g(st, 'attack_pkts_admitted', 'mean')}"
              f"  non-UDP {p5.g(st, 'attack_pkts_admitted_excl_udp_floods', 'mean')}"
              f"  benign blocked {p5.g(st, 'benign_conns', 'blocked', 'mean')}"
              f"  benign refused {p5.g(st, 'benign_conns', 'refused', 'mean')}")
        for rep, r in out[run]["per_rep"].items():
            if "reconnection" in r:
                print(f"     rep {rep} esc {r['escalations']} reconnection {r['reconnection']}")
    for k, v in out["comparisons"].items():
        print(f"{k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
