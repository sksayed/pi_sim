"""Offline analyses for the paper's new contributions (logged sessions only, no new runs).

  fanout       Fan-out contamination: the broker copies attack payloads to
               subscribers, so the classifier sees attacks on benign subscriber
               connections. Raw model attack rate on subscriber vs publisher
               connections, inside vs outside attack windows, per active family,
               and the client-share distributions that separate them.
  prevention   Prevention metric set per IPS run: block recall, effective block
               rate, prevented packet share, reply reduction, time to effective
               block, residual admission, benign cost.
  escalation   Two-level enforcement replayed with shared/admission_context.py on
               the IPS sessions: after N blocks in W s an address cannot open new
               connections, unless it holds an established benign session.
  context      Admission context each Stage 2 message would have carried
               (risk of the publishing address at that moment) and the
               quarantine rate at "hostile".

Usage:  cd experiments && python novel_extras.py
Writes: results/analysis/novel_extras.json, paper/journal/figures/fig_fanout.png,
        fig_escalation.png, fig_context.png
"""
from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

from analyze import RESULTS, REPO_ROOT, _read_csv, client_log_dirs
from review_extras import FAMILY_NAMES, FIG, S, sessions

sys.path.insert(0, str(REPO_ROOT))
from shared.admission_context import AddressState  # noqa: E402

SUB_SHARE = 0.3      # a connection whose median client share is below this mostly receives


def med(a):
    return float(np.median(a)) if len(a) else None


def active_family(s, ts: float, pad: float = 5.0):
    for name, a, b in s.windows_gw:
        if a - pad <= ts <= b + pad:
            return name
    return None


def conn_roles(s) -> dict:
    """Role of each benign/infra connection from the logs, not from its traffic.

    Client connections: benign_conns.csv on each client Pi records the local
    port and generator of every benign connection (steady, mixed, burst,
    subscriber). The mixed client subscribes only to its own command topic,
    which no attack targets, so it counts as a publisher. The gateway
    subscriber is the gateway's own loopback MQTT client (infrastructure).
    """
    gen = {}
    for d in client_log_dirs(s.cl):
        for r in _read_csv(d / "benign_conns.csv"):
            gen[(r["local_ip"], int(r["local_port"]))] = r["client"]
    roles = {}
    for c, src in s.conn_label.items():
        k = s.kind(src)
        if k == "infrastructure":
            roles[c] = "gateway subscriber"
        elif k == "benign":
            g = gen.get((c[0], c[1]))
            if g == "subscriber":
                roles[c] = "client subscriber"
            elif g in ("steady", "mixed", "burst"):
                roles[c] = "publisher"
        elif k == "attack":
            roles[c] = "attack"
    return roles


def forwarded_attack_publishes(s) -> dict:
    """Attack publishes that reached the gateway subscriber, from its console log."""
    txt = (s.gw / "gateway_console.log").read_text(errors="replace")
    return {"publish_flood": txt.count("device=flood-attacker"),
            "malformed": txt.count("malformed-attacker") + txt.count("Unknown crypto_type")}


# ── 1. fan-out contamination ─────────────────────────────────────────────────
def fanout() -> dict:
    out = {}
    share_hist = {"attack": [], "subscriber": []}
    for run in ("E1", "E2", "E4"):
        g = defaultdict(lambda: {"in": [0, 0, 0], "out": [0, 0, 0]})   # n, raw attack, final attack
        fam = defaultdict(lambda: [0, 0])                                # subscriber verdicts, raw attack
        fwd = []
        unroled = 0
        for s in sessions(run):
            roles = conn_roles(s)
            fwd.append(forwarded_attack_publishes(s))
            unroled += sum(1 for c, src in s.conn_label.items()
                           if s.kind(src) == "benign" and c not in roles)
            for v in s.verdicts:
                r = roles.get(v["conn"])
                if r is None:
                    continue
                w = "in" if s.in_window(v["ts"], 5.0) else "out"
                g[r][w][0] += 1
                g[r][w][1] += v["model"] == "ATTACK"
                g[r][w][2] += v["verdict"] == "ATTACK"
                if r in ("gateway subscriber", "client subscriber"):
                    f = active_family(s, v["ts"])
                    if f:
                        fam[f][0] += 1
                        fam[f][1] += v["model"] == "ATTACK"
                    if v["model"] == "ATTACK" and run != "E1":
                        share_hist["subscriber"].append(v["share"])
                elif r == "attack" and v["model"] == "ATTACK":
                    share_hist["attack"].append(v["share"])
        out[run] = {
            "by_role": {r: {w: {"verdicts": d[w][0],
                                "raw_attack_rate": d[w][1] / d[w][0] if d[w][0] else None,
                                "final_attack_rate": d[w][2] / d[w][0] if d[w][0] else None}
                            for w in ("in", "out")} for r, d in g.items()},
            "subscriber_raw_attack_by_family": {f: {"verdicts": n, "raw_attack_rate": a / n if n else None}
                                                for f, (n, a) in sorted(fam.items())},
            "forwarded_to_gateway_subscriber_per_session": fwd,
            "benign_conns_without_logged_role": unroled}
    a, sb = np.array(share_hist["attack"]), np.array(share_hist["subscriber"])
    out["client_share"] = {
        "attack_raw_flags": {"n": int(a.size), "median": med(a), "p05": float(np.percentile(a, 5)),
                             "share_below_0.3": float((a < 0.3).mean())},
        "subscriber_raw_flags": {"n": int(sb.size), "median": med(sb), "p95": float(np.percentile(sb, 95)),
                                 "share_at_or_above_0.3": float((sb >= 0.3).mean())}}
    out["_hist"] = {"attack": a.tolist(), "subscriber": sb.tolist()}
    return out


# ── 2. prevention metric set ─────────────────────────────────────────────────
def prevention(rx: dict) -> dict:
    out = {}
    for ids, ips in (("E2", "E3"), ("E4", "E5")):
        conns = blocked = eff = 0
        ttb_eff, admitted_before = [], []
        benign_conns = benign_blocked = 0
        for s in sessions(ips):
            drops = defaultdict(int)
            for c, n in s.cb_drop.items():
                drops[c] += n
            for c, n in s.cb_drop_b2c.items():
                drops[c] += n
            for c, n in s.ipt_drop.items():
                if c[2] == 6:
                    drops[c] += n
            for c, src in s.conn_label.items():
                k = s.kind(src)
                if k == "benign":
                    benign_conns += 1
                    benign_blocked += c in s.blocks
                if k != "attack":
                    continue
                conns += 1
                if c in s.blocks:
                    blocked += 1
                    if drops[c] > 0:
                        eff += 1
                        ttb_eff.append(s.blocks[c] - s.first_ts[c])
                        admitted_before.append(s.c2b[c] - s.cb_drop[c])
        p = rx["prevention"][f"{ids}_vs_{ips}"]
        deliv = []
        for s in sessions(ips):
            sent = sum(1 for d in client_log_dirs(s.cl) for r in _read_csv(d / "benign_sends.csv") if r.get("rc") == "0")
            got = sum(1 for _ in csv.DictReader(open(s.gw / "reencrypt_metrics.csv")))
            deliv.append(got / sent if sent else None)
        out[ips] = {"attack_conns": conns, "block_recall": blocked / conns,
                    "effective_block_rate": eff / conns, "effective_share_of_blocks": eff / blocked,
                    "prevented_packet_share": p["total_reduction"], "reply_reduction": p["replies_reduction"],
                    "residual_attack_pkts_per_run": p["total_ips"],
                    "time_to_effective_block_median_s": med(ttb_eff),
                    "time_to_effective_block_p95_s": float(np.percentile(ttb_eff, 95)),
                    "pkts_admitted_before_effective_block_median": med(admitted_before),
                    "benign_conns": benign_conns, "benign_conns_blocked": benign_blocked,
                    "benign_delivery_mean": float(np.mean(deliv))}
    return out


# ── 3. two-level enforcement replay ──────────────────────────────────────────
def replay_escalation(s, n_blocks: int, window: float, protect: bool) -> dict:
    allow = {ip.strip() for ip in s.gmeta["fw_settings"].get("FW_ALLOW_IPS", "").split(",") if ip.strip()}
    allow |= {ln.split("#")[0].strip() for p in [s.gw / "allow_ips_extra.txt"] if p.exists()
              for ln in p.read_text().splitlines() if ln.strip()}
    st = AddressState(window, n_blocks, protect, 3)
    ev = []
    for c, t in s.first_ts.items():
        if s.kind(s.conn_label.get(c, "")) in ("attack", "benign", "infrastructure"):
            ev.append((t, 0, "first", c, None))
    for v in s.verdicts:
        ev.append((v["ts"], 1, "verdict", v["conn"], v["verdict"] == "ATTACK"))
    for c, t in s.blocks.items():
        ev.append((t, 2, "block", c, None))
    ev.sort(key=lambda e: (e[0], e[1]))
    dropped, esc_at = set(), {}
    for t, _, kind, c, attack in ev:
        ip, port, proto = c
        if kind == "first":
            if st.escalated(ip) and ip not in allow and st.drop_new(ip, port, proto):
                dropped.add(c)
            else:
                st.on_packet(ip, port, proto, t)
        elif c in dropped:
            continue
        elif kind == "verdict":
            st.on_verdict(ip, port, proto, t, attack)
        elif kind == "block" and ip not in allow:
            if st.on_block(ip, port, proto, t):
                esc_at[ip] = t
    res = {"escalated": {ip: round(t - s.gmeta["start_wall_ns"] / 1e9, 1) for ip, t in esc_at.items()},
           "attack_conns_dropped": 0, "attack_pkts_newly_stopped": 0, "benign_conns_dropped": 0,
           "infra_conns_dropped": 0, "by_family": defaultdict(lambda: [0, 0])}
    for c in dropped:
        k, src = s.kind(s.conn_label[c]), s.conn_label[c]
        if k == "attack":
            admitted = s.c2b[c] - s.cb_drop[c]
            res["attack_conns_dropped"] += 1
            res["attack_pkts_newly_stopped"] += admitted
            res["by_family"][src][0] += 1
            res["by_family"][src][1] += admitted
        elif k == "benign":
            res["benign_conns_dropped"] += 1
        elif k == "infrastructure":
            res["infra_conns_dropped"] += 1
    res["by_family"] = dict(res["by_family"])
    return res


def escalation(rx: dict) -> dict:
    out = {"grid": []}
    for run in ("E3", "E5"):
        base_admitted = rx["prevention"][f"{'E2' if run == 'E3' else 'E4'}_vs_{run}"]["total_ips"]
        for n in (2, 5, 10, 20):
            for protect in (True, False):
                reps = [replay_escalation(s, n, 60.0, protect) for s in sessions(run)]
                fam = defaultdict(lambda: [0, 0])
                for r in reps:
                    for f, (a, b) in r["by_family"].items():
                        fam[f][0] += a
                        fam[f][1] += b
                stopped = float(np.mean([r["attack_pkts_newly_stopped"] for r in reps]))
                out["grid"].append({
                    "run": run, "N": n, "protect": protect,
                    "escalated_ips": [sorted(r["escalated"]) for r in reps],
                    "escalated_after_s": [r["escalated"] for r in reps],
                    "attack_conns_dropped_per_run": float(np.mean([r["attack_conns_dropped"] for r in reps])),
                    "attack_pkts_newly_stopped_per_run": stopped,
                    "residual_attack_pkts_before": base_admitted,
                    "residual_attack_pkts_after": base_admitted - stopped,
                    "benign_conns_dropped": sum(r["benign_conns_dropped"] for r in reps),
                    "infra_conns_dropped": sum(r["infra_conns_dropped"] for r in reps),
                    "by_family_total": {f: {"conns": a, "pkts": b} for f, (a, b) in fam.items()}})
    return out


# ── 4. admission context per Stage 2 message ─────────────────────────────────
def device_ip(s, device_id: str):
    if device_id.startswith("pi1"):
        return s.cmeta.get("client_ip") or s.gmeta.get("client_ip")
    for p in s.gmeta.get("peer_clients", []):
        if device_id.startswith(p.get("tag", "~")):
            return p["client_ip"]
    return None


def context() -> dict:
    out = {}
    for run in ("E1", "E2", "E3", "E4", "E5"):
        cnt = defaultdict(lambda: defaultdict(int))     # ip-role -> risk -> n
        for s in sessions(run):
            st = AddressState(60.0)
            ev = [(v["ts"], 0, v) for v in s.verdicts] + [(t, 1, c) for c, t in s.blocks.items()]
            rows = list(csv.DictReader(open(s.gw / "reencrypt_metrics.csv")))
            ev += [(int(r["ts_unix_ns"]) / 1e9, 2, r) for r in rows]
            ev.sort(key=lambda e: (e[0], e[1]))
            attackers = {c[0] for c, src in s.conn_label.items() if s.kind(src) == "attack"}
            for t, k, x in ev:
                if k == 0:
                    st.on_verdict(*x["conn"], t, x["verdict"] == "ATTACK")
                elif k == 1:
                    st.on_block(*x, t)
                else:
                    ip = device_ip(s, x["device_id"])
                    if ip is None:
                        continue
                    role = "shared address (also attacking)" if ip in attackers else "benign-only address"
                    cnt[role][st.context(ip, t).risk] += 1
        out[run] = {role: dict(d) | {"n": sum(d.values()),
                                     "hostile_share": d.get("hostile", 0) / sum(d.values()),
                                     "watch_share": d.get("watch", 0) / sum(d.values())}
                    for role, d in cnt.items()}
    return out


# ── figures ──────────────────────────────────────────────────────────────────
def figures(res: dict) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size": 7, "axes.grid": True, "grid.alpha": 0.3})

    # fan-out: left = raw attack rate by role, in/out of attack windows (E2+E4);
    # right = client share of raw attack flags, attack vs subscriber connections
    fig, axes = plt.subplots(1, 2, figsize=(3.5, 1.9), gridspec_kw={"width_ratios": [1.15, 1]})
    roles = ("gateway subscriber", "client subscriber", "publisher")
    vals = {w: [] for w in ("out", "in")}
    for r in roles:
        for w in ("out", "in"):
            n = sum(res["fanout"][run]["by_role"].get(r, {}).get(w, {}).get("verdicts", 0) for run in ("E2", "E4"))
            a = sum((res["fanout"][run]["by_role"].get(r, {}).get(w, {}).get("raw_attack_rate") or 0)
                    * res["fanout"][run]["by_role"].get(r, {}).get(w, {}).get("verdicts", 0) for run in ("E2", "E4"))
            vals[w].append(100 * a / n if n else 0)
    x = np.arange(len(roles))
    axes[0].bar(x - 0.2, vals["out"], 0.4, color="#a0aec0", label="no attack")
    axes[0].bar(x + 0.2, vals["in"], 0.4, color="#c05621", label="attack window")
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(["Gateway\nsub.", "Client\nsub.", "Publisher"], fontsize=6)
    axes[0].set_ylabel("Raw attack predictions (%)")
    axes[0].legend(fontsize=5.5, frameon=False, loc="upper right")
    bins = np.linspace(0, 1, 21)
    axes[1].hist(res["fanout"]["_hist"]["subscriber"], bins=bins, color="#c05621", alpha=0.8,
                 density=True, label="subscriber")
    axes[1].hist(res["fanout"]["_hist"]["attack"], bins=bins, color="#2b6cb0", alpha=0.6,
                 density=True, label="attack conn.")
    axes[1].axvline(0.3, color="black", lw=0.8, ls="--")
    axes[1].set_xlabel(r"Client share (raw attack flags)")
    axes[1].set_yticks([])
    axes[1].legend(fontsize=5.5, frameon=False, loc="upper center")
    fig.tight_layout()
    fig.savefig(FIG / "fig_fanout.png", dpi=300)
    plt.close(fig)

    # escalation: residual attack packets per run vs N, with/without protection
    fig, ax = plt.subplots(figsize=(3.5, 1.9))
    for run, c in (("E3", "#2b6cb0"), ("E5", "#c05621")):
        for protect, ls in ((True, "-"), (False, "--")):
            if run == "E3" and not protect:
                continue   # identical to protected: the attacking address carries no benign session
            rows = [r for r in res["escalation"]["grid"] if r["run"] == run and r["protect"] == protect]
            lab = "E3 (either)" if run == "E3" else f"E5, {'with' if protect else 'without'} protection"
            ax.plot([r["N"] for r in rows], [r["residual_attack_pkts_after"] for r in rows], ls, marker="o",
                    ms=2.5, color=c, lw=1, label=lab)
        base = rows[0]["residual_attack_pkts_before"]
        ax.axhline(base, color=c, lw=0.6, ls=":")
    ax.set_xscale("log", base=2)
    ax.set_xticks([2, 5, 10, 20])
    ax.set_xticklabels(["2", "5", "10", "20"])
    ax.set_xlabel("Blocks before an address is escalated (N, 60 s window)")
    ax.set_ylabel("Attack pkts admitted / run")
    ax.text(20, rows[0]["residual_attack_pkts_before"] - 60, "per-connection only", fontsize=5.5,
            ha="right", va="top")
    ax.legend(fontsize=5.5, frameon=False, loc="center right")
    fig.tight_layout()
    fig.savefig(FIG / "fig_escalation.png", dpi=300)
    plt.close(fig)

    # context: risk tag mix of Stage 2 messages by run and address role
    fig, ax = plt.subplots(figsize=(3.5, 1.7))
    cols = {"clear": "#9ae6b4", "watch": "#f6e05e", "hostile": "#c53030"}
    labels, i = [], 0
    for run in ("E1", "E2", "E3", "E4", "E5"):
        for role, d in res["context"][run].items():
            left = 0.0
            for k in ("clear", "watch", "hostile"):
                w = d.get(k, 0) / d["n"]
                ax.barh(i, w, left=left, color=cols[k], edgecolor="white", lw=0.3,
                        label=k if i == 0 else None)
                left += w
            labels.append(f"{run} {'shared' if role.startswith('shared') else 'benign-only'} (n={d['n']})")
            i += 1
    ax.set_yticks(range(len(labels)))
    ax.set_yticklabels(labels, fontsize=5.5)
    ax.invert_yaxis()
    ax.set_xlim(0, 1)
    ax.set_xlabel("Share of Stage 2 messages")
    ax.legend(fontsize=5.5, frameon=False, ncol=3, loc="lower center", bbox_to_anchor=(0.4, 1.0))
    fig.tight_layout()
    fig.savefig(FIG / "fig_context.png", dpi=300)
    plt.close(fig)


def main() -> None:
    rx = json.loads((RESULTS / "analysis" / "review_extras.json").read_text())
    res = {}
    for name, fn in (("fanout", fanout), ("prevention", lambda: prevention(rx)),
                     ("escalation", lambda: escalation(rx)), ("context", context)):
        print(f"... {name}", flush=True)
        res[name] = fn()
    figures(res)
    res["fanout"].pop("_hist")
    (RESULTS / "analysis" / "novel_extras.json").write_text(json.dumps(res, indent=1, default=str))
    print(json.dumps(res, indent=1, default=str)[:12000])


if __name__ == "__main__":
    main()
