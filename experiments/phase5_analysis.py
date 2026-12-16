#!/usr/bin/env python3
"""
phase5_analysis.py — Phase 5 results (docs/phase5_runbook.md, sections 7 and 8).

Reads the Phase 5 sessions under results/gateway/ and results/client/ and writes
results/analysis/phase5[_<tag>].json and .md. It changes no result file.

  resources    I0, A0–A3. System CPU (mean, P95; also above the same rep's I0)
               with the mean CPU clock; per-process CPU (mean, P95) and RSS
               (mean, peak); RAM used; NFQUEUE sampled peak backlog, drops and
               packets; uplink queue sampled peak and drops; Stage 2 per-message
               times; max temperature; throttling.
  attribution  G0 (client share off) vs G3 (on), E3 topology, no allow-list:
               benign-verdict flag rate, connections blocked by kind, benign
               delivery to the cloud.
  enforcement  IDS vs IPS inside Phase 5 (P2 vs P3, P4 vs P5 and P5N): attack
               packets admitted to the broker, connections refused by
               escalation, escalation times, benign refusals and delivery.
               Reps 90–92 (E3, E5, per-connection only) are given as the
               reference from results/analysis/review_extras.json.
  context      P1–P5, P5N: admission-risk mix of the messages the cloud
               accepted, by address role, and the quarantined share.

Rules (runbook section 7):
  - None means "not measured" (component off, or column absent); it is shown
    as N/A and never averaged as zero.
  - Each value is the mean over reps with the min and max across reps.
  - Admitted attack packets = client-to-broker packets the firewall saw, minus
    packets it dropped for a blocked connection, minus packets it dropped for
    an escalated address (both drops are logged after `packet_parsed`).
  - System CPU is also given without the resource monitor's own CPU, which is
    measurement cost, not gateway cost; "above idle" uses that figure.
  - A session counts only if Pi A completed it, Pi B's log is present where the
    run has Pi B, and experiments/phase5_check.py finds no failure; others are
    listed as missing or incomplete.
  - Benign publishers keep one connection each, so a refused benign reconnect has
    no logged port; its effect shows as failed benign publishes (rc != 0).
  - Results are reported as measured; nothing here is tuned to earlier values.

Usage:
    python experiments/phase5_analysis.py --reps 93 94 95          # reported runs
    python experiments/phase5_analysis.py --reps 900 --tag dry     # dry runs
"""
from __future__ import annotations

import argparse
import csv
import functools
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from analyze import RESULTS, _events, _read_csv, client_log_dirs  # noqa: E402
from review_extras import Session  # noqa: E402

from experiments import phase5_check, plan  # noqa: E402

GW, CL, OUT = RESULTS / "gateway", RESULTS / "client", RESULTS / "analysis"
PROCS = ("mosquitto", "firewall", "gateway", "monitor")
RISKS = ("clear", "watch", "hostile", "unknown")
UDP_FLOODS = ("udp_flood", "udp_flood_ddos")   # Mosquitto has no UDP listener (paper, Table "prevention")


# ── helpers ──────────────────────────────────────────────────────────────────
def num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def mean(v):
    v = [x for x in v if x is not None]
    return statistics.fmean(v) if v else None


def p95(v):
    v = [x for x in v if x is not None]
    return float(np.percentile(v, 95)) if v else None     # as review_extras.py


def median(v):
    v = [x for x in v if x is not None]
    return statistics.median(v) if v else None


def ratio(a, b):
    return a / b if a is not None and b else None


def agg(per_rep: list[dict]) -> dict:
    """Mean over reps with min and max, leaf by leaf. None leaves are skipped;
    a leaf that is None in every rep stays None."""
    if not per_rep:
        return {}
    keys = []
    for d in per_rep:
        keys += [k for k in d if k not in keys]
    out = {}
    for k in keys:
        vals = [d.get(k) for d in per_rep]
        if any(isinstance(v, dict) for v in vals):
            out[k] = agg([v for v in vals if isinstance(v, dict)])
        elif all(isinstance(v, (int, float, bool)) or v is None for v in vals):
            nums = [float(v) for v in vals if v is not None]
            out[k] = ({"mean": statistics.fmean(nums), "min": min(nums), "max": max(nums), "n": len(nums)}
                      if nums else None)
        else:
            out[k] = vals
    return out


CHECK = {"on": True}      # --no-check: only for dry runs recorded before a check existed


@functools.lru_cache(maxsize=None)
def usable(run: str, gw: Path, cl: Path) -> bool:
    if not ((gw / "meta.json").exists() and (cl / "meta.json").exists()):
        return False
    if not json.loads((cl / "meta.json").read_text()).get("completed"):
        return False
    if plan.has_pi_b(run) and not (cl / "peers" / "pi2" / "meta.json").exists():
        return False
    if not CHECK["on"]:
        return True
    try:
        return not phase5_check.check(gw)[1]                    # no failed check
    except Exception as exc:                                    # damaged file: not usable
        print(f"... {gw.name}: check failed to run ({exc!r}); counted as missing", flush=True)
        return False


def session_dirs(run: str, reps) -> list[tuple[int, Path, Path]]:
    return [(rep, GW / f"{run}_rep{rep}", CL / f"{run}_rep{rep}") for rep in reps
            if usable(run, GW / f"{run}_rep{rep}", CL / f"{run}_rep{rep}")]


def benign_publishes(cl: Path) -> tuple[int, int]:
    """(publish attempts, publishes the client library accepted: rc == 0)."""
    rows = [r for d in client_log_dirs(cl) for r in _read_csv(d / "benign_sends.csv")]
    return len(rows), sum(1 for r in rows if r.get("rc") == "0")


def uploads(gw: Path) -> list[dict]:
    path = gw / "cloud_uplink.jsonl"
    if not path.exists():
        return []
    recs = []
    for line in path.open():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("event") == "https_result":
            recs.append(r)
    return recs


def delivery(gw: Path, cl: Path, stage2: bool) -> dict:
    attempts, sent = benign_publishes(cl)
    out = {"benign_publish_attempts": attempts, "benign_sent": sent,
           "benign_publish_failed": attempts - sent, "benign_publish_failed_share": ratio(attempts - sent, attempts)}
    if not stage2:
        return out | {"stage2_processed": None, "cloud_accepted": None,
                      "stage2_delivery": None, "cloud_delivery": None, "cloud_delivery_of_attempts": None}
    processed = len(_read_csv(gw / "reencrypt_metrics.csv"))
    accepted = sum(1 for r in uploads(gw) if r.get("ok") and not r.get("duplicate"))
    return out | {"stage2_processed": processed, "cloud_accepted": accepted,
                  "stage2_delivery": ratio(processed, sent), "cloud_delivery": ratio(accepted, sent),
                  "cloud_delivery_of_attempts": ratio(accepted, attempts)}


# ── resources ────────────────────────────────────────────────────────────────
def resources_session(gw: Path) -> dict:
    meta = json.loads((gw / "meta.json").read_text())
    st = meta.get("stages") or {}
    s1, s2 = st.get("stage1", True), st.get("stage2", True)
    rows = _read_csv(gw / "resources.csv")
    col = lambda c: [num(r.get(c)) for r in rows]            # noqa: E731
    last = lambda c: next((x for x in reversed(col(c)) if x is not None), None)    # noqa: E731
    first = lambda c: next((x for x in col(c) if x is not None), None)              # noqa: E731
    ncores = sum(1 for k in (rows[0] if rows else {}) if k.startswith("cpu") and k[3:-4].isdigit())
    excl = [None if None in (num(r.get("cpu_total_pct")), num(r.get("monitor_cpu_pct"))) or not ncores
            else num(r["cpu_total_pct"]) - num(r["monitor_cpu_pct"]) / ncores for r in rows]
    thr = []
    for r in rows:
        try:
            thr.append(int(r.get("throttled") or "", 16))
        except ValueError:
            pass
    out = {
        "samples": len(rows),
        "cpu_total_pct": {"mean": mean(col("cpu_total_pct")), "p95": p95(col("cpu_total_pct"))},
        "cpu_excl_monitor_pct": {"mean": mean(excl), "p95": p95(excl)},
        "cpu_mhz_mean": mean(col("cpu_mhz")),
        "mem_used_mb": {"mean": mean(col("mem_used_mb")), "peak": max(filter(None, col("mem_used_mb")), default=None)},
        "temp_c_max": max(filter(None, col("temp_c")), default=None),
        # vcgencmd get_throttled: bits 0-3 now, bits 16-19 since boot (sticky)
        "throttled_during": any(v & 0xF for v in thr) if thr else None,
        "throttle_event_new_since_boot": bool((thr[-1] & ~thr[0]) & 0xF0000) if thr else None,
        "procs": {},
    }
    for p in PROCS:
        cpu, rss = col(f"{p}_cpu_pct"), col(f"{p}_rss_mb")
        seen = [x for x in rss if x is not None]
        out["procs"][p] = ({"cpu_pct_mean": mean(cpu), "cpu_pct_p95": p95(cpu),
                            "rss_mb_mean": mean(rss), "rss_mb_peak": max(seen)} if seen else None)
    if s1:
        d = [num(last(c)) - num(first(c)) if last(c) is not None and first(c) is not None else None
             for c in ("nfq_dropped", "nfq_user_dropped", "nfq_id_seq")]
        out["nfqueue"] = {"backlog_peak_sampled": max(filter(lambda x: x is not None, col("nfq_queue_total")), default=None),
                          "dropped": None if d[0] is None else d[0] + (d[1] or 0),
                          "packets": d[2]}
    else:
        out["nfqueue"] = None
    if s2:
        status = gw / "uplink_status.json"
        s = json.loads(status.read_text()) if status.exists() else {}
        out["uplink"] = {"queue_peak_sampled": max(filter(lambda x: x is not None, col("uplink_qsize")), default=None),
                         "dropped": s.get("dropped"), "failed": s.get("failed"), "submitted": s.get("submitted")}
        m = _read_csv(gw / "reencrypt_metrics.csv")
        ms = lambda c: median([num(r.get(c)) / 1e6 if num(r.get(c)) is not None else None for r in m])  # noqa: E731
        out["stage2_ms_median"] = {"reencrypt": ms("t_reencrypt_ns"), "device_open": ms("t_device_open_ns"),
                                   "recv_to_done": ms("t_recv_to_done_ns"), "messages": len(m)}
    else:
        out["uplink"] = None
        out["stage2_ms_median"] = None
    return out


def resources(reps) -> dict:
    per = {run: {rep: resources_session(gw) for rep, gw, _ in session_dirs(run, reps)}
           for run in ("I0", "A0", "A1", "A2", "A3")}
    for run in ("A0", "A1", "A2", "A3"):
        for rep, r in per[run].items():
            idle = per["I0"].get(rep)
            diff = lambda *k: (g(r, *k) - g(idle, *k)                                  # noqa: E731
                               if idle and None not in (g(r, *k), g(idle, *k)) else None)
            r["above_idle"] = {"cpu_total_pct_mean": diff("cpu_total_pct", "mean"),
                               "cpu_excl_monitor_pct_mean": diff("cpu_excl_monitor_pct", "mean"),
                               "cpu_excl_monitor_pct_p95": diff("cpu_excl_monitor_pct", "p95"),
                               "mem_used_mb_mean": diff("mem_used_mb", "mean")}
    return {run: {"reps": sorted(d), "stats": agg(list(d.values())), "per_rep": d} for run, d in per.items()}


# ── firewall-side helpers for P and G runs ───────────────────────────────────
def escalation_events(s: Session) -> tuple[dict, list]:
    drops = defaultdict(int)
    escalated = []
    for ev in _events(s.gw):
        k = ev.get("event")
        if k == "packet_dropped_escalated":
            drops[(ev["src_ip"], ev["sport"], ev["proto"])] += 1
        elif k == "address_escalated":
            escalated.append((ev["ip"], ev["ts"]))
    return drops, escalated


def teardown_ts(s: Session) -> float | None:
    """Gateway time at which Pi A stopped its benign clients (it then drains DRAIN_S
    before stop_wall_ns). Blocks after this come from connections being closed."""
    stop = s.cmeta.get("stop_wall_ns")
    if not stop:
        return None
    gt = s.label.by_ip.get(s.cmeta.get("client_ip") or s.gmeta.get("client_ip")) or {}
    return stop / 1e9 - plan.DRAIN_S - 2.0 + gt.get("offset", 0.0)


def blocked_split(s: Session, c, d: dict, t_end) -> None:
    if c in s.blocks:
        d["blocked"] += 1
        d["blocked_at_teardown"] += t_end is not None and s.blocks[c] >= t_end


def attack_ips(s: Session) -> set:
    return {c[0] for c, src in s.conn_label.items() if s.kind(src) == "attack"}


def device_ip(s: Session, device_id: str):
    if device_id.startswith("pi1"):
        return s.gmeta.get("client_ip") or s.cmeta.get("client_ip")
    for p in s.gmeta.get("peer_clients") or []:
        if device_id.startswith(p.get("tag", "~")):
            return p.get("client_ip")
    return None


def enforcement_session(s: Session) -> dict:
    esc_drop, escalated = escalation_events(s)
    stage2 = (s.gmeta.get("stages") or {}).get("stage2", True)
    start = s.gmeta["start_wall_ns"] / 1e9
    attackers = attack_ips(s)
    benign_ips = {ip for ip in {c[0] for c, src in s.conn_label.items() if s.kind(src) == "benign"}}
    admitted = admitted_no_udp = conns = blocked = refused = 0
    refused_pkts = 0
    by_family = {a[0]: 0 for a in plan.ATTACKS}
    esc_kind = defaultdict(lambda: {"conns": 0, "packets": 0})
    for c, n in esc_drop.items():
        k = s.kind(s.conn_label.get(c, "unlabelled"))
        k = k if k in ("attack", "benign", "infrastructure") else "unlabelled or other"
        esc_kind[k]["conns"] += 1
        esc_kind[k]["packets"] += n
    benign = {"conns": 0, "blocked": 0, "blocked_at_teardown": 0, "refused": 0}
    infra = {"conns": 0, "blocked": 0, "blocked_at_teardown": 0, "refused": 0}
    t_end = teardown_ts(s)
    for c, src in s.conn_label.items():
        k = s.kind(src)
        if k == "attack":
            conns += 1
            n = s.c2b[c] - s.cb_drop[c] - esc_drop.get(c, 0)
            admitted += n
            admitted_no_udp += 0 if src in UDP_FLOODS else n
            by_family[src] = by_family.get(src, 0) + n
            blocked += c in s.blocks
            refused += esc_drop.get(c, 0) > 0
            refused_pkts += esc_drop.get(c, 0)
        elif k in ("benign", "infrastructure"):
            d = benign if k == "benign" else infra
            d["conns"] += 1
            blocked_split(s, c, d, t_end)
            d["refused"] += esc_drop.get(c, 0) > 0
    esc = []
    for ip, ts in escalated:
        role = ("shared address (benign + attack)" if ip in attackers and ip in benign_ips
                else "attack-only address" if ip in attackers else "benign-only address")
        esc.append({"ip": ip, "role": role, "after_s": round(ts - start, 1)})
    return {"attack_conns": conns, "attack_conns_blocked": blocked, "attack_pkts_admitted": admitted,
            "attack_pkts_admitted_excl_udp_floods": admitted_no_udp,
            "attack_pkts_admitted_by_family": dict(by_family),
            "attack_conns_refused_by_escalation": refused, "attack_pkts_dropped_by_escalation": refused_pkts,
            "benign_conns": benign, "gateway_subscriber_conns": infra, "escalations": esc,
            "escalated_addresses": len(esc),
            "escalation_refused_by_kind": {k: esc_kind[k] for k in
                                           ("attack", "benign", "infrastructure", "unlabelled or other")},
            "delivery": delivery(s.gw, s.cl, stage2)}


def enforcement(reps) -> dict:
    out = {}
    for run in ("P2", "P3", "P4", "P5", "P5N"):
        per = {rep: enforcement_session(Session(gw.name)) for rep, gw, _ in session_dirs(run, reps)}
        out[run] = {"reps": sorted(per), "per_rep": per,
                    "stats": agg([{k: v for k, v in r.items() if k != "escalations"} for r in per.values()])}
    for ids, ips in (("P2", "P3"), ("P4", "P5"), ("P4", "P5N")):
        row = {}
        for key, suffix in (("attack_pkts_admitted", ""), ("attack_pkts_admitted_excl_udp_floods", "_excl_udp_floods")):
            a = (out[ids]["stats"].get(key) or {}).get("mean")
            b = (out[ips]["stats"].get(key) or {}).get("mean")
            row |= {f"ids_admitted_mean{suffix}": a, f"ips_admitted_mean{suffix}": b,
                    f"reduction{suffix}": (1 - b / a) if a and b is not None else None}
        out[f"{ips}_vs_{ids}"] = row
    rx = RESULTS / "analysis" / "review_extras.json"
    if rx.exists():
        p = json.loads(rx.read_text()).get("prevention", {})
        # Runbook 2a: compare P3/P5 with E3/E5 on Stage 1 quantities only.
        for ips, ref in (("P3", "E2_vs_E3"), ("P5", "E4_vs_E5"), ("P5N", "E4_vs_E5")):
            r = p.get(ref) or {}
            row = {"reference": f"{ref[-2:]} reps 90-92, per-connection blocking only"}
            for key, refval in (("attack_pkts_admitted", r.get("total_ips")),
                                ("attack_pkts_admitted_excl_udp_floods",
                                 _excl_udp(r.get("families") or {})["ips_admitted_excl_udp_floods"])):
                b = (out[ips]["stats"].get(key) or {}).get("mean")
                row[key] = {"reference": refval, "phase5": b,
                            "change": (b / refval - 1) if refval and b is not None else None}
            out[f"{ips}_vs_{ref[-2:]}_reps_90_92"] = row
        out["reference_reps_90_92_per_connection_only"] = {
            k: {"ids_admitted": v.get("total_ids"), "ips_admitted": v.get("total_ips"),
                "reduction": v.get("total_reduction"),
                **_excl_udp(v.get("families") or {})}
            for k, v in p.items()}
    return out


def _excl_udp(fams: dict) -> dict:
    i = sum(r.get("ids_to_broker") or 0 for f, r in fams.items() if f not in UDP_FLOODS)
    p = sum(r.get("ips_to_broker") or 0 for f, r in fams.items() if f not in UDP_FLOODS)
    return {"ids_admitted_excl_udp_floods": i, "ips_admitted_excl_udp_floods": p,
            "reduction_excl_udp_floods": 1 - p / i if i else None}


# ── attribution ──────────────────────────────────────────────────────────────
def attribution_session(s: Session) -> dict:
    n = flagged = raw = 0
    for v in s.verdicts:
        if s.kind(v["src"]) == "benign":
            n += 1
            flagged += v["verdict"] == "ATTACK"
            raw += v["model"] == "ATTACK"
    kinds = defaultdict(lambda: {"conns": 0, "blocked": 0, "blocked_at_teardown": 0})
    t_end = teardown_ts(s)
    for c, src in s.conn_label.items():
        k = s.kind(src)
        if k in ("attack", "benign", "infrastructure"):
            kinds[k]["conns"] += 1
            blocked_split(s, c, kinds[k], t_end)
    gamma = num(s.gmeta["fw_settings"].get("FW_MIN_CLIENT_SHARE"))
    allow = s.gmeta["fw_settings"].get("FW_ALLOW_IPS", "")
    return {"gamma": gamma, "allow_list_empty": not allow.strip(),
            "benign_verdicts": n, "benign_flag_rate": ratio(flagged, n), "benign_raw_model_attack_rate": ratio(raw, n),
            "attack_conns": dict(kinds["attack"]), "benign_conns": dict(kinds["benign"]),
            "gateway_subscriber_conns": dict(kinds["infrastructure"]),
            "delivery": delivery(s.gw, s.cl, True)}


def attribution(reps) -> dict:
    out = {}
    for run in ("G0", "G3"):
        per = {rep: attribution_session(Session(gw.name)) for rep, gw, _ in session_dirs(run, reps)}
        out[run] = {"reps": sorted(per), "per_rep": per, "stats": agg(list(per.values()))}
    return out


# ── admission context ────────────────────────────────────────────────────────
def context_session(s: Session) -> dict:
    attackers = attack_ips(s)
    cnt = defaultdict(lambda: defaultdict(int))
    quarantined = defaultdict(int)
    missing_tag = unmapped = 0
    for r in uploads(s.gw):
        if not r.get("ok") or r.get("duplicate"):
            continue
        ip = device_ip(s, r.get("device_id", ""))
        if ip is None:
            unmapped += 1
            continue
        role = "shared address (also attacks)" if ip in attackers else "benign-only address"
        risk = r.get("admission_risk")
        if risk is None:
            missing_tag += 1
            continue
        cnt[role][risk] += 1
        quarantined[role] += bool(r.get("quarantined"))
    out = {"messages_without_tag": missing_tag, "messages_unmapped_device": unmapped}
    for role, d in cnt.items():
        n = sum(d.values())
        out[role] = {"n": n, **{f"{k}_share": d.get(k, 0) / n for k in RISKS},
                     "quarantined_share": quarantined[role] / n}
    return out


def context(reps) -> dict:
    out = {}
    for run in ("P1", "P2", "P3", "P4", "P5", "P5N"):
        per = {rep: context_session(Session(gw.name)) for rep, gw, _ in session_dirs(run, reps)}
        out[run] = {"reps": sorted(per), "per_rep": per, "stats": agg(list(per.values()))}
    return out


# ── report ───────────────────────────────────────────────────────────────────
def f(x, nd=1, pct=False):
    if x is None:
        return "N/A"
    if isinstance(x, dict):
        if x.get("mean") is None:
            return "N/A"
        m, lo, hi = x["mean"], x["min"], x["max"]
        if pct:
            m, lo, hi = 100 * m, 100 * lo, 100 * hi
        return f"{m:.{nd}f}" + ("" if x["n"] < 2 or lo == hi else f" ({lo:.{nd}f}–{hi:.{nd}f})")
    return f"{100 * x:.{nd}f}" if pct else f"{x:.{nd}f}"


def g(d, *path):
    for p in path:
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def markdown(res: dict) -> str:
    L = [f"# Phase 5 results ({res['label']})", "",
         f"Plan `{res['plan_id']}`; reps {res['reps']}. Values: mean over reps (min–max across reps). "
         "N/A = not measured (component off).", ""]
    r = res["resources"]
    L += ["## Resources (gateway; I0 idle, A0 none, A1 IPS, A2 PQC, A3 both)", "",
          "System CPU % is the mean over the 4 cores without the resource monitor's own CPU; "
          "process CPU % has 100 = one core.", "",
          "| Run | n | CPU % mean | CPU % P95 | above idle mean | above idle P95 | CPU % incl. monitor | "
          "CPU MHz | RAM MB | RAM above idle | Mosquitto CPU % | IPS CPU % | IPS RSS peak MB | PQC CPU % | "
          "PQC RSS peak MB | Monitor CPU % | NFQ backlog peak | NFQ drops | Uplink q peak | Uplink drops | "
          "Stage 2 ms | Max °C | Throttled |",
          "|" + "---|" * 23]
    for run in ("I0", "A0", "A1", "A2", "A3"):
        s = r[run]["stats"]
        if not s:
            L.append(f"| {run} | 0 |" + " |" * 21)
            continue
        thr = [g(s, k, "max") for k in ("throttled_during", "throttle_event_new_since_boot")]
        L.append("| " + " | ".join([
            run, str(len(r[run]["reps"])), f(g(s, "cpu_excl_monitor_pct", "mean"), 2),
            f(g(s, "cpu_excl_monitor_pct", "p95"), 2), f(g(s, "above_idle", "cpu_excl_monitor_pct_mean"), 2),
            f(g(s, "above_idle", "cpu_excl_monitor_pct_p95"), 2), f(g(s, "cpu_total_pct", "mean"), 2),
            f(g(s, "cpu_mhz_mean"), 0),
            f(g(s, "mem_used_mb", "mean"), 0), f(g(s, "above_idle", "mem_used_mb_mean"), 0),
            f(g(s, "procs", "mosquitto", "cpu_pct_mean")),
            f(g(s, "procs", "firewall", "cpu_pct_mean")), f(g(s, "procs", "firewall", "rss_mb_peak"), 0),
            f(g(s, "procs", "gateway", "cpu_pct_mean")), f(g(s, "procs", "gateway", "rss_mb_peak"), 0),
            f(g(s, "procs", "monitor", "cpu_pct_mean")),
            f(g(s, "nfqueue", "backlog_peak_sampled"), 0), f(g(s, "nfqueue", "dropped"), 0),
            f(g(s, "uplink", "queue_peak_sampled"), 0), f(g(s, "uplink", "dropped"), 0),
            f(g(s, "stage2_ms_median", "reencrypt"), 2), f(g(s, "temp_c_max")),
            "N/A" if all(x is None for x in thr) else ("yes" if any(thr) else "no")]) + " |")
    a = res["attribution"]
    L += ["", "## Attribution (G0 γ = 0 vs G3 γ = 0.3; E3 topology, no allow-list)", "",
          "| Run | n | Benign flag rate % | Benign raw model attack % | Attack conns blocked | "
          "Benign conns blocked | Gateway-subscriber conns blocked | Cloud delivery % |", "|" + "---|" * 8]
    for run in ("G0", "G3"):
        s = a[run]["stats"]
        L.append("| " + " | ".join([
            run, str(len(a[run]["reps"])), f(g(s, "benign_flag_rate"), 2, True),
            f(g(s, "benign_raw_model_attack_rate"), 1, True),
            f"{f(g(s, 'attack_conns', 'blocked'), 0)} / {f(g(s, 'attack_conns', 'conns'), 0)}",
            f"{f(g(s, 'benign_conns', 'blocked'), 1)} / {f(g(s, 'benign_conns', 'conns'), 0)} "
            f"({f(g(s, 'benign_conns', 'blocked_at_teardown'), 1)} at teardown)",
            f"{f(g(s, 'gateway_subscriber_conns', 'blocked'), 1)} / {f(g(s, 'gateway_subscriber_conns', 'conns'), 0)} "
            f"({f(g(s, 'gateway_subscriber_conns', 'blocked_at_teardown'), 1)} at teardown)",
            f(g(s, "delivery", "cloud_delivery"), 1, True)]) + " |")
    e = res["enforcement"]
    L += ["", "## Enforcement (escalation N = 5 blocks in 60 s; P5N without protection)", "",
          "| Run | n | Attack pkts admitted | excl. UDP floods | Attack conns blocked | Refused by escalation | "
          "Escalated addresses | Non-attack conns refused | Benign conns blocked | Benign publishes failed | "
          "Cloud delivery % |",
          "|" + "---|" * 11]
    for run in ("P2", "P3", "P4", "P5", "P5N"):
        s = e[run]["stats"]
        L.append("| " + " | ".join([
            run, str(len(e[run]["reps"])), f(g(s, "attack_pkts_admitted"), 0),
            f(g(s, "attack_pkts_admitted_excl_udp_floods"), 0),
            f(g(s, "attack_conns_blocked"), 0), f(g(s, "attack_conns_refused_by_escalation"), 0),
            f(g(s, "escalated_addresses"), 1),
            f"{f(g(s, 'escalation_refused_by_kind', 'benign', 'conns'), 1)} benign, "
            f"{f(g(s, 'escalation_refused_by_kind', 'infrastructure', 'conns'), 1)} subscriber, "
            f"{f(g(s, 'escalation_refused_by_kind', 'unlabelled or other', 'conns'), 1)} unlabelled",
            f"{f(g(s, 'benign_conns', 'blocked'), 1)} ({f(g(s, 'benign_conns', 'blocked_at_teardown'), 1)} at teardown)",
            f(g(s, "delivery", "benign_publish_failed"), 0),
            f(g(s, "delivery", "cloud_delivery"), 1, True)]) + " |")
    L += [""]
    for k in ("P3_vs_P2", "P5_vs_P4", "P5N_vs_P4"):
        x = e.get(k, {})
        L.append(f"- {k}: admitted {f(x.get('ids_admitted_mean'), 0)} (IDS) → {f(x.get('ips_admitted_mean'), 0)} "
                 f"(IPS); reduction {f(x.get('reduction'), 1, True)} %; excluding UDP floods "
                 f"{f(x.get('ids_admitted_mean_excl_udp_floods'), 0)} → {f(x.get('ips_admitted_mean_excl_udp_floods'), 0)}, "
                 f"reduction {f(x.get('reduction_excl_udp_floods'), 1, True)} %")
    for k in ("P3_vs_E3_reps_90_92", "P5_vs_E5_reps_90_92", "P5N_vs_E5_reps_90_92"):
        x = e.get(k) or {}
        a1, a2 = x.get("attack_pkts_admitted") or {}, x.get("attack_pkts_admitted_excl_udp_floods") or {}
        L.append(f"- {k} ({x.get('reference', '')}): admitted {f(a1.get('reference'), 0)} → "
                 f"{f(a1.get('phase5'), 0)}, change {f(a1.get('change'), 1, True)} %; excluding UDP floods "
                 f"{f(a2.get('reference'), 0)} → {f(a2.get('phase5'), 0)}, change {f(a2.get('change'), 1, True)} %")
    ref = e.get("reference_reps_90_92_per_connection_only") or {}
    for k, x in ref.items():
        L.append(f"- reps 90–92 {k} (per-connection only): {f(x.get('ids_admitted'), 0)} → "
                 f"{f(x.get('ips_admitted'), 0)}; reduction {f(x.get('reduction'), 1, True)} %; excluding UDP floods "
                 f"{f(x.get('ids_admitted_excl_udp_floods'), 0)} → {f(x.get('ips_admitted_excl_udp_floods'), 0)}, "
                 f"reduction {f(x.get('reduction_excl_udp_floods'), 1, True)} %")
    L += ["", "Escalations (address role, seconds after session start):", ""]
    for run in ("P3", "P5", "P5N"):
        for rep, d in sorted(e[run]["per_rep"].items()):
            items = ", ".join(f"{x['role']} at {x['after_s']} s" for x in d["escalations"]) or "none"
            L.append(f"- {run} rep {rep}: {items}")
    c = res["context"]
    L += ["", "## Admission context (messages accepted by the cloud)", "",
          "| Run | Address role | n | clear % | watch % | hostile % | unknown % | quarantined % |",
          "|" + "---|" * 8]
    for run in ("P1", "P2", "P3", "P4", "P5", "P5N"):
        s = c[run]["stats"]
        for role in sorted(k for k in s if not k.startswith("messages_")):
            d = s[role]
            L.append("| " + " | ".join([run, role, f(g(d, "n"), 0)] +
                                       [f(g(d, f"{k}_share"), 1, True) for k in RISKS] +
                                       [f(g(d, "quarantined_share"), 1, True)]) + " |")
        if g(s, "messages_without_tag", "mean"):
            L.append(f"| {run} | (no context tag) | {f(g(s, 'messages_without_tag'), 0)} | | | | | |")
        if g(s, "messages_unmapped_device", "mean"):
            L.append(f"| {run} | (device without address) | {f(g(s, 'messages_unmapped_device'), 0)} | | | | | |")
    missing = [f"{run} rep {rep}" for run in plan.PHASE5_RUNS for rep in res["reps_requested"]
               if not session_dirs(run, [rep])]
    L += ["", "Missing or incomplete sessions: " + (", ".join(missing) if missing else "none"), ""]
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reps", type=int, nargs="+", default=list(plan.PHASE5_REPS))
    ap.add_argument("--tag", default="", help="output suffix, e.g. dry → phase5_dry.json")
    ap.add_argument("--no-check", action="store_true",
                    help="count sessions that fail phase5_check (dry runs from older code only)")
    args = ap.parse_args()
    if args.no_check and not all(r >= plan.PHASE5_DRY_REP for r in args.reps):
        ap.error("--no-check is for dry runs only")
    CHECK["on"] = not args.no_check
    dry = all(r >= plan.PHASE5_DRY_REP for r in args.reps)
    res = {"label": ("dry run, not for the paper" if dry else "reported reps"), "plan_id": plan.PLAN_ID,
           "sessions_checked": CHECK["on"],
           "reps_requested": args.reps,
           "reps": sorted({rep for run in plan.PHASE5_RUNS for rep, _, _ in session_dirs(run, args.reps)})}
    for name, fn in (("resources", resources), ("attribution", attribution),
                     ("enforcement", enforcement), ("context", context)):
        print(f"... {name}", flush=True)
        res[name] = fn(args.reps)
    OUT.mkdir(parents=True, exist_ok=True)
    stem = "phase5" + (f"_{args.tag}" if args.tag else "")
    (OUT / f"{stem}.json").write_text(json.dumps(res, indent=1, default=str))
    md = markdown(res)
    (OUT / f"{stem}.md").write_text(md)
    print(md)
    print(f"\nwrote {OUT / (stem + '.json')} and .md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
