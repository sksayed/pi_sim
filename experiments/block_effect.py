"""Does a block cut off a live connection, and how long does it take?

For every IPS session (E3, E5) and every attack connection that was blocked:
  effective   = at least one packet of that tuple was dropped after the block
                (callback drop, client-bound drop, or iptables counter; the rule's
                protocol is kept, so UDP blocks count their own rule's drops)
  effective_inbound = the same, counting only client-to-broker drops (callback
                or iptables rule), not broker replies dropped on the way back
  ineffective_after_fin_rst = blocked, nothing dropped afterwards, and a TCP FIN
                or RST (either direction) was seen before the block
  time_to_block = block event time - first packet of the flow (s)
A block on a tuple that never sees another packet names a finished connection.

Usage:  python experiments/block_effect.py [rep ...]     (default 90 91 92)
Writes: results/analysis/block_effect.json
"""
from __future__ import annotations

import json
import statistics
import sys
from collections import defaultdict

from analyze import RESULTS, Labeller, _events, _iptables_drops_by_proto

RUNS = ("E3", "E5")


def session(name: str) -> dict:
    gw, cl = RESULTS / "gateway" / name, RESULTS / "client" / name
    gmeta = json.loads((gw / "meta.json").read_text())
    cmeta = json.loads((cl / "meta.json").read_text())
    label = Labeller(cmeta, gmeta, cl, float(gmeta["fw_settings"].get("FW_FLOW_TIMEOUT_S", 10)))
    attack_names = {w[0] for w in label.windows}
    conn_label, first_ns, blocked_ts, drops = {}, {}, {}, defaultdict(int)
    inbound = defaultdict(int)   # client-to-broker packets dropped (callback or iptables rule)
    fin_rst = {}                 # first FIN or RST seen on the connection, either direction
    bverdicts, bflag = 0, 0
    for ev in _events(gw):
        kind = ev.get("event")
        if kind == "packet_parsed":
            if ev.get("proto") == 6 and ev.get("flags", 0) & 0x05:          # FIN or RST
                c = ((ev["dst_ip"], ev["dport"], 6) if ev.get("sport") == 1883
                     else (ev["src_ip"], ev["sport"], 6))
                fin_rst.setdefault(c, ev["ts"])
            continue
        if kind in ("verdict", "flow_unclassified", "flow_open_at_shutdown"):
            c = (ev["client_ip"], ev["client_port"], ev["flow_proto"])
            conn_label.setdefault(c, label(*c, ev["nfqueue_first_wall_ns"]))
            first_ns.setdefault(c, ev["nfqueue_first_wall_ns"])
            if kind == "verdict" and conn_label[c] == "benign":
                bverdicts += 1
                bflag += ev["verdict"] == "ATTACK"
        elif kind == "block_applied":
            blocked_ts[(ev["ip"], ev["src_port"], ev["proto"])] = ev["ts"]
        elif kind == "packet_dropped":
            drops[(ev["src_ip"], ev["sport"], ev["proto"])] += 1
            inbound[(ev["src_ip"], ev["sport"], ev["proto"])] += 1
        elif kind == "packet_dropped_to_client":
            drops[(ev["client_ip"], ev["client_port"], ev["proto"])] += 1
    for ip, port, proto, pkts in _iptables_drops_by_proto(gw):
        drops[(ip, port, proto)] += pkts
        inbound[(ip, port, proto)] += pkts
    fam = defaultdict(lambda: {"conns": 0, "blocked": 0, "effective": 0, "effective_inbound": 0,
                               "ineffective_after_fin_rst": 0, "ttb": []})
    for c, src in conn_label.items():
        if src not in attack_names:
            continue
        f = fam[src]
        f["conns"] += 1
        if c in blocked_ts:
            f["blocked"] += 1
            f["effective"] += drops[c] > 0
            f["effective_inbound"] += inbound[c] > 0
            f["ineffective_after_fin_rst"] += drops[c] == 0 and c in fin_rst and fin_rst[c] <= blocked_ts[c]
            f["ttb"].append(blocked_ts[c] - first_ns[c] / 1e9)
    benign_conns = sum(1 for s in conn_label.values() if s == "benign")
    return {"session": name, "families": dict(fam), "benign_conns": benign_conns,
            "benign_verdicts": bverdicts, "benign_flagged": bflag,
            "benign_blocked": sum(1 for c in blocked_ts if conn_label.get(c) == "benign")}


def main() -> None:
    reps = [int(a) for a in sys.argv[1:]] or [90, 91, 92]
    out = {}
    for run in RUNS:
        sess = [session(f"{run}_rep{r}") for r in reps]
        keys = ("conns", "blocked", "effective", "effective_inbound", "ineffective_after_fin_rst")
        fam = defaultdict(lambda: {**{k: 0 for k in keys}, "ttb": []})
        for s in sess:
            for k, v in s["families"].items():
                for key in keys:
                    fam[k][key] += v[key]
                fam[k]["ttb"] += v["ttb"]
        rows = {}
        for k, v in sorted(fam.items()):
            t = v.pop("ttb")
            v["ttb_median_s"] = statistics.median(t) if t else None
            v["ttb_p95_s"] = sorted(t)[int(0.95 * (len(t) - 1))] if t else None
            rows[k] = v
        tot = {k: sum(v[k] for v in rows.values()) for k in keys}
        out[run] = {"families": rows, "total": tot,
                    "benign_conns": sum(s["benign_conns"] for s in sess),
                    "benign_verdicts": sum(s["benign_verdicts"] for s in sess),
                    "benign_flagged": sum(s["benign_flagged"] for s in sess),
                    "benign_blocked": sum(s["benign_blocked"] for s in sess)}
    (RESULTS / "analysis" / "block_effect.json").write_text(json.dumps(out, indent=2))
    for run, r in out.items():
        print(run, r["total"], {k: r[k] for k in r if k.startswith("benign")})
        for k, v in r["families"].items():
            print(f"  {k:20s} {v}")


if __name__ == "__main__":
    main()
