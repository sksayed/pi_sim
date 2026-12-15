"""Flow-segment lifecycle of connect-flood connections (E3, E5; reps 90-92).

Stage 1 deletes a flow entry after every verdict, so the next packet of the
connection opens a new segment. This script lists, for each connect-flood
connection, the packet count of every verdict's segment and whether the verdict
was packet-triggered (FIN/RST or every 20 packets) or came from the idle reaper
(no t_inspection_ns). Connections are attributed to the attack window that
contains their first packet; benign ports logged by the clients are excluded.

Output: results/analysis/segment_lifecycle.json
"""

from __future__ import annotations

import collections
import csv
import gzip
import json
import statistics as st
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPS = (90, 91, 92)
FAMILIES = ("connect_flood", "connect_flood_ddos")


def client_dirs(session: str):
    base = ROOT / "results" / "client" / session
    yield base
    yield base / "peers" / "pi2"


def windows_and_ports(session: str):
    wins, benign = [], set()
    for d in client_dirs(session):
        ip = json.loads((d / "meta.json").read_text())["client_ip"]
        aw = d / "attack_windows.csv"
        if aw.exists():
            for r in csv.DictReader(aw.open()):
                wins.append((ip, r["attack"], int(r["start_wall_ns"]), int(r["end_wall_ns"])))
        bc = d / "benign_conns.csv"
        if bc.exists():
            for r in csv.DictReader(bc.open()):
                benign.add((ip, int(r["local_port"])))
    return wins, benign


def session_connections(session: str):
    wins, benign = windows_and_ports(session)
    ips = {w[0] for w in wins}
    conns = collections.defaultdict(list)
    with gzip.open(ROOT / "results" / "gateway" / session / "firewall.jsonl.gz", "rt") as f:
        for line in f:
            if '"event":"verdict"' not in line:
                continue
            d = json.loads(line)
            key = (d["client_ip"], d["client_port"])
            if d["client_ip"] not in ips or d["flow_proto"] != 6 or key in benign:
                continue
            conns[key].append(d)
    out = collections.defaultdict(list)
    for (ip, _port), vs in conns.items():
        vs.sort(key=lambda d: d["t_verdict_wall_ns"])
        t0 = vs[0]["nfqueue_first_wall_ns"]
        fam = [a for (wip, a, b, e) in wins if wip == ip and b - 5e9 <= t0 <= e + 15e9]
        if not fam or fam[0] not in FAMILIES:
            continue
        out[fam[0]].append([
            {"pkts": v["flow_pkts"], "verdict": v["verdict"],
             "trigger": "packet" if v.get("t_inspection_ns") else "reaper",
             "t_s": (v["t_verdict_wall_ns"] - t0) / 1e9}
            for v in vs
        ])
    return out


def summarize(conns: list) -> dict:
    pat = collections.Counter(
        " + ".join(f"{s['pkts']} ({s['trigger']})" for s in c) for c in conns)
    two = [c for c in conns if len(c) >= 2 and c[0]["verdict"] == "ATTACK" and c[1]["verdict"] == "ATTACK"]
    return {
        "connections": len(conns),
        "total_packets_median": st.median(sum(s["pkts"] for s in c) for c in conns),
        "segment_patterns": dict(pat.most_common(8)),
        "two_attack_verdicts": len(two),
        "second_verdict_by_reaper": sum(c[1]["trigger"] == "reaper" for c in two),
        "first_verdict_s_median": st.median(c[0]["t_s"] for c in two) if two else None,
        "second_verdict_s_median": st.median(c[1]["t_s"] for c in two) if two else None,
    }


def main() -> None:
    res = {}
    for run in ("E3", "E5"):
        pooled = collections.defaultdict(list)
        for rep in REPS:
            for fam, cs in session_connections(f"{run}_rep{rep}").items():
                pooled[fam].extend(cs)
        res[run] = {fam: summarize(cs) for fam, cs in sorted(pooled.items())}
    out = ROOT / "results" / "analysis" / "segment_lifecycle.json"
    out.write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
