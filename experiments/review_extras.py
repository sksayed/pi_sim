"""Additional live-evaluation results requested in the paper review (no new runs).

Everything here is recomputed from the Phase 4 logs of reps 90-92 (E1-E5):

  outcomes     per-connection outcome matrix (blocked / flagged-not-blocked /
               classified-never-flagged / unclassified), attack and benign
  prevention   attack packets that reached the broker, IDS (E2/E4) vs IPS (E3/E5)
               on the same attack schedule, plus broker replies to the attacker
  delay        benign publish-to-accept delay and jitter inside vs outside attack
               windows, Stage 1 inspection and Stage 2 handler time likewise
  reconnect    attack connections opened by an address after its first block,
               and what an address-level block would have cost benign traffic
  robustness   tau / gamma / K sweep re-applied to the logged class probabilities
               of the IDS and benign-only sessions (no allow-list)
  detect_time  time from a connection's first packet to its first attack verdict
  load         Stage 1 inspection time against queue packet rate (1 s bins)
  receiver     cloud receiver CPU and RSS during the sessions

Usage:  python experiments/review_extras.py
Writes: results/analysis/review_extras.json and paper/journal/figures/fig_rev_*.png
"""
from __future__ import annotations

import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path

import numpy as np

from analyze import RESULTS, REPO_ROOT, Labeller, _events, _iptables_drops, _read_csv, client_log_dirs

REPS = (90, 91, 92)
RUNS = ("E1", "E2", "E3", "E4", "E5")
BROKER = 1883
FIG = REPO_ROOT / "paper" / "journal" / "figures"
FAMILY_NAMES = {
    "flood": "Publish flood", "malformed": "Malformed MQTT", "slowloris": "Slow connection",
    "connect_flood": "Connect flood (serial)", "connect_flood_ddos": "Connect flood (5 thr.)",
    "port_scan": "Port scan", "vul_scan": "Vulnerability scan", "udp_flood": "UDP flood",
    "udp_flood_ddos": "UDP flood (5 thr.)", "syn_flood": "SYN flood",
}


def pct(a, q):
    return float(np.percentile(a, q)) if len(a) else None


def dist(a) -> dict:
    a = np.asarray(a, dtype=float)
    if not a.size:
        return {"n": 0}
    return {"n": int(a.size), "median": float(np.median(a)), "p95": pct(a, 95), "p99": pct(a, 99),
            "iqr": pct(a, 75) - pct(a, 25), "mean": float(a.mean()), "sd": float(a.std())}


# ── Session loading ──────────────────────────────────────────────────────────
class Session:
    def __init__(self, name: str):
        self.name = name
        gw, cl = RESULTS / "gateway" / name, RESULTS / "client" / name
        self.gw, self.cl = gw, cl
        self.gmeta = json.loads((gw / "meta.json").read_text())
        self.cmeta = json.loads((cl / "meta.json").read_text())
        self.run = self.cmeta["run"]
        fw = self.gmeta["fw_settings"]
        self.ips = fw.get("FW_BLOCK_VERDICT", "false").lower() == "true"
        self.label = Labeller(self.cmeta, self.gmeta, cl, float(fw.get("FW_FLOW_TIMEOUT_S", 10)))
        self.attack_names = {w[0] for w in self.label.windows}
        self.class_names = fw["FW_CLASS_NAMES"].split(",")
        # attack windows on the gateway clock: client time = gateway time - offset
        self.windows_gw = []
        for gt in self.label.by_ip.values():
            for name_, s, e in gt["windows"]:
                self.windows_gw.append((name_, s + gt["offset"], e + gt["offset"]))
        self._load()

    def in_window(self, t_s: float, pad: float = 0.0) -> bool:
        return any(s - pad <= t_s <= e + pad for _, s, e in self.windows_gw)

    def _load(self):
        self.verdicts = []                        # dicts, arrival order
        self.unclassified = {}                    # conn -> event
        self.blocks = {}                          # conn -> ts
        self.first_ts = {}                        # conn -> first packet ts (s)
        self.c2b = defaultdict(int)               # client->broker packets seen by NFQUEUE
        self.b2c = defaultdict(int)               # broker->client packets seen by NFQUEUE
        self.b2c_bytes = defaultdict(int)
        self.cb_drop = defaultdict(int)           # client->broker dropped in callback
        self.cb_drop_b2c = defaultdict(int)
        self.pkt_sec = defaultdict(int)           # packets per second through NFQUEUE
        for ev in _events(self.gw):
            k = ev.get("event")
            if k == "packet_parsed":
                if ev["dport"] == BROKER:
                    conn = (ev["src_ip"], ev["sport"], ev["proto"])
                    self.c2b[conn] += 1
                else:
                    conn = (ev["dst_ip"], ev["dport"], ev["proto"])
                    self.b2c[conn] += 1
                    self.b2c_bytes[conn] += ev["payload_len"]
                self.first_ts.setdefault(conn, ev["ts"])
                self.pkt_sec[int(ev["ts"])] += 1
            elif k == "verdict":
                conn = (ev["client_ip"], ev["client_port"], ev["flow_proto"])
                p = ev.get("class_probabilities") or {}
                self.verdicts.append({
                    "conn": conn, "first_ns": ev["nfqueue_first_wall_ns"], "ts": ev["ts"],
                    "verdict": ev["verdict"], "model": ev["model_verdict"],
                    "share": ev["client_share"], "p": p, "insp": ev.get("t_inspection_ns", 0),
                    "pkts": ev["flow_pkts"], "allow": ev.get("allowlisted", False),
                })
            elif k in ("flow_unclassified", "flow_open_at_shutdown"):
                conn = (ev["client_ip"], ev["client_port"], ev["flow_proto"])
                self.unclassified.setdefault(conn, ev)
            elif k == "block_applied":
                self.blocks.setdefault((ev["ip"], ev["src_port"], ev["proto"]), ev["ts"])
            elif k == "packet_dropped":
                self.cb_drop[(ev["src_ip"], ev["sport"], ev["proto"])] += 1
            elif k == "packet_dropped_to_client":
                self.cb_drop_b2c[(ev["client_ip"], ev["client_port"], ev["proto"])] += 1
        self.ipt_drop = defaultdict(int)
        for ip, port, n in _iptables_drops(self.gw):
            for proto in (6, 17):
                self.ipt_drop[(ip, port, proto)] += n
        # one label per connection, from the first packet the gateway saw
        self.conn_label = {}
        for v in self.verdicts:
            self.conn_label.setdefault(v["conn"], self.label(*v["conn"], v["first_ns"]))
        for c, ev in self.unclassified.items():
            self.conn_label.setdefault(c, self.label(*c, ev["nfqueue_first_wall_ns"]))
        for c, t in self.first_ts.items():
            self.conn_label.setdefault(c, self.label(*c, int(t * 1e9)))
        for v in self.verdicts:
            v["src"] = self.conn_label[v["conn"]]

    def kind(self, src: str) -> str:
        if src in self.attack_names:
            return "attack"
        return src  # benign / infrastructure / unlabelled / other


_cache: dict[str, Session] = {}


def S(name: str) -> Session:
    if name not in _cache:
        _cache[name] = Session(name)
    return _cache[name]


def sessions(run: str) -> list[Session]:
    return [S(f"{run}_rep{r}") for r in REPS]


# ── 1. Per-connection outcome matrix ─────────────────────────────────────────
OUTCOMES = ("blocked", "flagged_not_blocked", "classified_never_flagged", "unclassified")


def outcome_of(s: Session, conn) -> str:
    if conn in s.blocks:
        return "blocked"
    vs = s._by_conn.get(conn, [])
    if vs:
        return "flagged_not_blocked" if any(v["verdict"] == "ATTACK" for v in vs) else "classified_never_flagged"
    return "unclassified"


def outcomes() -> dict:
    out = {}
    for run in RUNS:
        fam = defaultdict(lambda: dict.fromkeys(OUTCOMES, 0))
        kinds = defaultdict(lambda: dict.fromkeys(OUTCOMES, 0))
        for s in sessions(run):
            s._by_conn = defaultdict(list)
            for v in s.verdicts:
                s._by_conn[v["conn"]].append(v)
            for conn, src in s.conn_label.items():
                if conn[0] in s.label.infra_ips and src != "infrastructure":
                    continue
                k = s.kind(src)
                if k not in ("attack", "benign", "infrastructure"):
                    continue
                o = outcome_of(s, conn)
                kinds[k][o] += 1
                if k == "attack":
                    fam[src][o] += 1
        out[run] = {"by_kind": {k: dict(v) for k, v in kinds.items()},
                    "by_family": {k: dict(v) for k, v in sorted(fam.items())}}
        # binary confusion at the connection level (positive = blocked, IPS runs only)
        a, b = kinds.get("attack", {}), kinds.get("benign", {})
        if any(s.ips for s in sessions(run)):
            tp, fn = a.get("blocked", 0), sum(a.values()) - a.get("blocked", 0)
            fp, tn = b.get("blocked", 0), sum(b.values()) - b.get("blocked", 0)
            out[run]["block_confusion"] = {"TP": tp, "FN": fn, "FP": fp, "TN": tn,
                                           "block_recall": tp / (tp + fn) if tp + fn else None,
                                           "block_precision": tp / (tp + fp) if tp + fp else None}
        # same matrix for "flagged at least once" (detection at connection level)
        tpd = a.get("blocked", 0) + a.get("flagged_not_blocked", 0)
        fpd = b.get("blocked", 0) + b.get("flagged_not_blocked", 0)
        out[run]["detect_confusion"] = {"TP": tpd, "FN": sum(a.values()) - tpd,
                                        "FP": fpd, "TN": sum(b.values()) - fpd}
    return out


# ── 2. Prevention: attack packets that reached the broker, IDS vs IPS ────────
def prevention() -> dict:
    out = {}
    for ids_run, ips_run in (("E2", "E3"), ("E4", "E5")):
        per = {}
        for run in (ids_run, ips_run):
            fam = defaultdict(lambda: defaultdict(list))
            for s in sessions(run):
                acc = defaultdict(lambda: defaultdict(int))
                for conn, src in s.conn_label.items():
                    if src not in s.attack_names:
                        continue
                    a = acc[src]
                    a["conns"] += 1
                    a["to_broker"] += s.c2b[conn] - s.cb_drop[conn]
                    a["dropped"] += s.cb_drop[conn] + s.ipt_drop.get(conn, 0)
                    a["broker_replies"] += s.b2c[conn] - s.cb_drop_b2c[conn]
                    a["broker_reply_bytes"] += s.b2c_bytes[conn]
                for f in s.attack_names:
                    for key in ("conns", "to_broker", "dropped", "broker_replies", "broker_reply_bytes"):
                        fam[f][key].append(acc[f][key])
            per[run] = {f: {k: statistics.mean(v) for k, v in d.items()} for f, d in sorted(fam.items())}
        rows = {}
        for f in per[ids_run]:
            i, p = per[ids_run][f], per[ips_run].get(f, {})
            red = (1 - p.get("to_broker", 0) / i["to_broker"]) if i["to_broker"] else None
            rows[f] = {"ids_to_broker": i["to_broker"], "ips_to_broker": p.get("to_broker"),
                       "ips_dropped": p.get("dropped"), "reduction": red,
                       "ids_broker_replies": i["broker_replies"], "ips_broker_replies": p.get("broker_replies")}
        tot_i = sum(r["ids_to_broker"] for r in rows.values())
        tot_p = sum(r["ips_to_broker"] or 0 for r in rows.values())
        rep_i = sum(r["ids_broker_replies"] for r in rows.values())
        rep_p = sum(r["ips_broker_replies"] or 0 for r in rows.values())
        out[f"{ids_run}_vs_{ips_run}"] = {
            "families": rows, "total_ids": tot_i, "total_ips": tot_p,
            "total_reduction": 1 - tot_p / tot_i if tot_i else None,
            "replies_ids": rep_i, "replies_ips": rep_p,
            "replies_reduction": 1 - rep_p / rep_i if rep_i else None}
    return out


# ── 3. Benign delay and jitter inside vs outside attack windows ──────────────
def _cloud_accepts() -> list[dict]:
    rows = []
    for line in open(RESULTS / "cloud" / "uplink.jsonl"):
        if '"accept"' not in line or "t_e2e_ns" not in line:
            continue
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        rows.append(e)
    return rows


def jitter(values: list[float]) -> float | None:
    """Mean absolute difference of consecutive delays (RFC 3550 style, no smoothing)."""
    if len(values) < 2:
        return None
    a = np.asarray(values)
    return float(np.mean(np.abs(np.diff(a))))


def delay() -> dict:
    accepts = _cloud_accepts()
    out = {}
    for run in RUNS:
        grp = {"in": defaultdict(list), "out": defaultdict(list)}
        insp = {"in": [], "out": []}
        handler = {"in": [], "out": []}
        dev_open = {"in": [], "out": []}
        for s in sessions(run):
            start, stop = s.gmeta["start_wall_ns"], s.gmeta["stop_wall_ns"] + 10e9
            for e in accepts:
                tg = e["t_gateway_recv_ns"]
                if not (start <= tg <= stop):
                    continue
                w = "in" if s.in_window(tg / 1e9, pad=5.0) else "out"
                grp[w][(s.name, e["device_id"])].append((e["seq"], e["t_e2e_ns"] / 1e6))
            for v in s.verdicts:
                if v["insp"] and v["src"] in ("benign", "infrastructure"):
                    insp["in" if s.in_window(v["ts"], 5.0) else "out"].append(v["insp"] / 1e6)
            for r in _read_csv(s.gw / "reencrypt_metrics.csv"):
                w = "in" if s.in_window(int(r["ts_unix_ns"]) / 1e9, 5.0) else "out"
                handler[w].append(int(r["t_reencrypt_ns"]) / 1e6)
                if r.get("t_device_open_ns"):
                    dev_open[w].append(int(r["t_device_open_ns"]) / 1e6)
        res = {}
        for w in ("in", "out"):
            d = [x for seqs in grp[w].values() for _, x in seqs]
            jit = [jitter([x for _, x in sorted(seqs)]) for seqs in grp[w].values()]
            jit = [j for j in jit if j is not None]
            res[w] = {"publish_to_accept_ms": dist(d),
                      "jitter_ms_median_over_devices": float(np.median(jit)) if jit else None,
                      "stage1_inspection_benign_ms": dist(insp[w]),
                      "stage2_reencrypt_ms": dist(handler[w]),
                      "device_open_ms": dist(dev_open[w])}
        out[run] = res
    return out


# ── 4. Reconnection and blocklist coverage ───────────────────────────────────
def reconnect() -> dict:
    out = {}
    for run in ("E3", "E5"):
        rows = []
        for s in sessions(run):
            first_block = {}
            for (ip, port, proto), t in sorted(s.blocks.items(), key=lambda x: x[1]):
                first_block.setdefault(ip, t)
            r = {"session": s.name, "blocklist_size": len(s.blocks), "by_ip": {}}
            for ip, t0 in first_block.items():
                later = [c for c, src in s.conn_label.items()
                         if c[0] == ip and src in s.attack_names and s.first_ts.get(c, 0) > t0]
                later_blocked = [c for c in later if c in s.blocks]
                admitted = sum(s.c2b[c] - s.cb_drop[c] for c in later if c not in s.blocks)
                # what an address-level block at t0 would have cost the benign publishers there
                benign_after = 0
                for d in client_log_dirs(s.cl):
                    meta = json.loads((d / "meta.json").read_text()) if (d / "meta.json").exists() else {}
                    if (meta.get("client_ip") or s.label.client_ip) != ip:
                        continue
                    off = float(meta.get("clock_offset_s", 0.0))
                    benign_after += sum(1 for row in _read_csv(d / "benign_sends.csv")
                                        if row.get("rc") == "0" and int(row["ts_unix_ns"]) / 1e9 + off > t0)
                benign_total = sum(1 for d in client_log_dirs(s.cl) for row in _read_csv(d / "benign_sends.csv")
                                   if row.get("rc") == "0")
                r["by_ip"][ip] = {
                    "attack_conns_after_first_block": len(later),
                    "of_which_blocked": len(later_blocked),
                    "unblocked_later_attack_pkts_admitted": admitted,
                    "benign_publishes_after_first_block_same_ip": benign_after,
                    "benign_publishes_total_session": benign_total,
                }
            rows.append(r)
        out[run] = rows
    return out


# ── 5. Robustness sweep on logged probabilities (IDS + benign-only) ──────────
TAUS = (0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)
GAMMAS = (0.0, 0.1, 0.2, 0.3, 0.5, 0.7)
KS = (1, 2, 3, 4)


def decide(v, tau, gamma, benign="Benign") -> bool:
    p = v["p"]
    if not p:
        return v["model"] == "ATTACK" and v["share"] >= gamma
    pb = p.get(benign, 0.0)
    top = max(p, key=p.get)
    return top != benign and pb < 1 - tau and v["share"] >= gamma


def robustness() -> dict:
    sess = [s for run in ("E1", "E2", "E4") for s in sessions(run)]
    # sanity: the deployed setting reproduces the logged verdicts
    agree = n = 0
    for s in sess:
        for v in s.verdicts:
            n += 1
            agree += decide(v, 0.5, 0.3) == (v["verdict"] == "ATTACK")
    out = {"replay_agreement_deployed": agree / n, "verdicts": n, "grid": []}
    for tau in TAUS:
        for gamma in GAMMAS:
            tp = fp = fn = tn = 0
            per_conn = defaultdict(list)
            for s in sess:
                for v in s.verdicts:
                    a = decide(v, tau, gamma)
                    k = s.kind(v["src"])
                    if k == "attack":
                        tp += a
                        fn += not a
                    elif k == "benign":
                        fp += a
                        tn += not a
                    if k in ("attack", "benign", "infrastructure"):
                        per_conn[(s.name, v["conn"], k, v["src"])].append(a)
            row = {"tau": tau, "gamma": gamma,
                   "precision": tp / (tp + fp) if tp + fp else None,
                   "recall": tp / (tp + fn) if tp + fn else None,
                   "benign_flag_rate": fp / (fp + tn) if fp + tn else None}
            for K in KS:
                cnt = defaultdict(lambda: [0, 0])
                for (_, _, k, _), seq in per_conn.items():
                    run_len, hit = 0, False
                    for a in seq:
                        run_len = run_len + 1 if a else 0
                        if run_len >= K:
                            hit = True
                            break
                    cnt[k][0] += 1
                    cnt[k][1] += hit
                row[f"K{K}"] = {k: {"conns": c[0], "would_block": c[1]} for k, c in cnt.items()}
            out["grid"].append(row)
    return out


# ── 6. Time to first detection, per family (IDS runs) ────────────────────────
def detect_time() -> dict:
    out = {}
    for run in ("E2", "E4"):
        fam = defaultdict(list)
        npk = defaultdict(list)
        for s in sessions(run):
            seen = set()
            for v in s.verdicts:
                if v["src"] in s.attack_names and v["verdict"] == "ATTACK" and v["conn"] not in seen:
                    seen.add(v["conn"])
                    fam[v["src"]].append(v["ts"] - v["first_ns"] / 1e9)
                    npk[v["src"]].append(v["pkts"])
        out[run] = {f: {"conns_detected": len(t), "median_s": float(np.median(t)),
                        "p95_s": pct(t, 95), "median_pkts_at_first_flag": float(np.median(npk[f]))}
                    for f, t in sorted(fam.items())}
    return out


# ── 7. Stage 1 inspection time vs queue load ─────────────────────────────────
def load() -> dict:
    bins = [(0, 50), (50, 200), (200, 500), (500, 1000), (1000, 10**9)]
    acc = defaultdict(list)
    for run in RUNS:
        for s in sessions(run):
            for v in s.verdicts:
                if not v["insp"]:
                    continue
                r = s.pkt_sec.get(int(v["ts"]), 0)
                for lo, hi in bins:
                    if lo <= r < hi:
                        acc[(lo, hi)].append(v["insp"] / 1e6)
    peak = max(max(S(f"{r}_rep{x}").pkt_sec.values()) for r in RUNS for x in REPS)
    return {"peak_pkts_per_s": peak,
            "bins": [{"pkts_per_s": f"{lo}-{hi if hi < 10**9 else 'max'}", **dist(acc[(lo, hi)])}
                     for lo, hi in bins]}


# ── 8. Cloud receiver resources ──────────────────────────────────────────────
def receiver() -> dict:
    wins = [(s.gmeta["start_wall_ns"], s.gmeta["stop_wall_ns"]) for run in RUNS for s in sessions(run)]
    cpu, rss = [], []
    for line in open(RESULTS / "cloud" / "uplink.jsonl"):
        if '"resource"' not in line:
            continue
        e = json.loads(line)
        # resource samples are on the receiver clock; the LAN offset is a few ms
        if any(a <= e["t_ns"] <= b for a, b in wins):
            cpu.append(e["cpu_percent"])
            rss.append(e["rss_kb"] / 1024)
    return {"cpu_percent": dist(cpu), "rss_mb": dist(rss)}


# ── Figures ──────────────────────────────────────────────────────────────────
def figures(res: dict) -> None:
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 7, "axes.grid": True, "grid.alpha": 0.3})
    col = {"blocked": "#2b6cb0", "flagged_not_blocked": "#dd6b20",
           "classified_never_flagged": "#a0aec0", "unclassified": "#e2e8f0"}
    lab = {"blocked": "Blocked", "flagged_not_blocked": "Flagged, not blocked",
           "classified_never_flagged": "Classified, never flagged", "unclassified": "Unclassified (<3 pkts)"}

    # (a) connection outcomes per family, E3 and E5 pooled
    fam = defaultdict(lambda: dict.fromkeys(OUTCOMES, 0))
    for run in ("E3", "E5"):
        for f, d in res["outcomes"][run]["by_family"].items():
            for o in OUTCOMES:
                fam[f][o] += d[o]
    order = sorted(fam, key=lambda f: fam[f]["blocked"] / max(1, sum(fam[f].values())))
    fig, ax = plt.subplots(figsize=(3.5, 2.6))
    for i, f in enumerate(order):
        tot, left = sum(fam[f].values()), 0.0
        for o in OUTCOMES:
            w = fam[f][o] / tot
            ax.barh(i, w, left=left, color=col[o], edgecolor="white", lw=0.3, label=lab[o] if i == 0 else None)
            left += w
    ax.set_yticks(range(len(order)))
    ax.set_yticklabels([f"{FAMILY_NAMES.get(f, f)} (n={sum(fam[f].values())})" for f in order], fontsize=6)
    ax.set_xlim(0, 1)
    ax.set_xlabel("Share of attack connections (E3+E5)")
    ax.legend(fontsize=5.5, ncol=2, loc="upper center", bbox_to_anchor=(0.4, -0.2), frameon=False)
    fig.tight_layout()
    fig.savefig(FIG / "fig_rev_outcomes.png", dpi=300)
    plt.close(fig)

    # (b) attack packets reaching the broker, IDS vs IPS
    p = res["prevention"]["E2_vs_E3"]["families"]
    fams = sorted(p, key=lambda f: -p[f]["ids_to_broker"])
    fig, ax = plt.subplots(figsize=(3.5, 2.4))
    y = np.arange(len(fams))
    ax.barh(y + 0.2, [p[f]["ids_to_broker"] for f in fams], 0.4, color="#a0aec0", label="IDS (E2)")
    ax.barh(y - 0.2, [max(p[f]["ips_to_broker"] or 0, 0.5) for f in fams], 0.4, color="#2b6cb0", label="IPS (E3)")
    ax.set_xscale("log")
    ax.set_yticks(y)
    ax.set_yticklabels([FAMILY_NAMES.get(f, f) for f in fams], fontsize=6)
    ax.invert_yaxis()
    ax.set_xlabel("Attack packets admitted by the firewall per run")
    ax.legend(fontsize=6, frameon=False, loc="lower right")
    fig.tight_layout()
    fig.savefig(FIG / "fig_rev_prevention.png", dpi=300)
    plt.close(fig)

    # (c) robustness: attack conns blocked vs tau (gamma=0.3); benign+infra blocked by gamma and K
    fig, axes = plt.subplots(1, 2, figsize=(3.5, 1.9))
    grid = res["robustness"]["grid"]
    for K, c in zip(KS, ("#c53030", "#2b6cb0", "#2f855a", "#6b46c1")):
        rows = [r for r in grid if r["gamma"] == 0.3]
        att = [r[f"K{K}"]["attack"]["would_block"] / r[f"K{K}"]["attack"]["conns"] for r in rows]
        axes[0].plot([r["tau"] for r in rows], att, marker="o", ms=2, color=c, lw=1, label=f"K={K}")
    axes[0].set_xlabel(r"$\tau$ ($\gamma$=0.3)")
    axes[0].set_ylabel("Attack conns blocked")
    axes[0].legend(fontsize=5.5, frameon=False, loc="center left")
    gammas = (0.0, 0.1, 0.2, 0.3, 0.5)
    w = 0.2
    for j, (K, c) in enumerate(zip(KS, ("#c53030", "#2b6cb0", "#2f855a", "#6b46c1"))):
        vals = []
        for g in gammas:
            r = next(r for r in grid if r["gamma"] == g and r["tau"] == 0.5)
            vals.append(r[f"K{K}"]["benign"]["would_block"] + r[f"K{K}"].get("infrastructure", {}).get("would_block", 0))
        axes[1].bar(np.arange(len(gammas)) + (j - 1.5) * w, vals, w, color=c)
    axes[1].set_xticks(range(len(gammas)))
    axes[1].set_xticklabels([str(g) for g in gammas])
    axes[1].set_xlabel(r"$\gamma$ ($\tau$=0.5)")
    axes[1].set_ylabel("Benign+infra conns blocked")
    fig.tight_layout()
    fig.savefig(FIG / "fig_rev_robustness.png", dpi=300)
    plt.close(fig)

    # (d) benign publish-to-accept delay in/out of attack windows
    fig, ax = plt.subplots(figsize=(3.5, 2.0))
    accepts = _cloud_accepts()
    data, labels = [], []
    for run in ("E2", "E3", "E4", "E5"):
        d_in, d_out = [], []
        for s in sessions(run):
            for e in accepts:
                tg = e["t_gateway_recv_ns"]
                if s.gmeta["start_wall_ns"] <= tg <= s.gmeta["stop_wall_ns"] + 10e9:
                    (d_in if s.in_window(tg / 1e9, 5.0) else d_out).append(e["t_e2e_ns"] / 1e6)
        data += [d_out, d_in]
        labels += [f"{run}\nno attack", f"{run}\nattack"]
    bp = ax.boxplot(data, showfliers=False, widths=0.6, patch_artist=True)
    for i, b in enumerate(bp["boxes"]):
        b.set_facecolor("#bee3f8" if i % 2 == 0 else "#fbd38d")
    ax.set_xticks(range(1, len(labels) + 1))
    ax.set_xticklabels(labels, fontsize=5.5)
    ax.set_ylabel("Publish-to-accept (ms)")
    fig.tight_layout()
    fig.savefig(FIG / "fig_rev_delay_windows.png", dpi=300)
    plt.close(fig)


def main() -> None:
    res = {}
    for name, fn in (("outcomes", outcomes), ("prevention", prevention), ("delay", delay),
                     ("reconnect", reconnect), ("robustness", robustness), ("detect_time", detect_time),
                     ("load", load), ("receiver", receiver)):
        print(f"... {name}", flush=True)
        res[name] = fn()
    out = RESULTS / "analysis" / "review_extras.json"
    out.write_text(json.dumps(res, indent=1, default=str))
    figures(res)
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
