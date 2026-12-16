#!/usr/bin/env python3
"""
phase5_check.py — check Phase 5 sessions before trusting them (docs/phase5_runbook.md).

Run after each block, first on the dry runs (reps 900+), then on reps 93–95:

    python experiments/phase5_check.py                 # every Phase 5 session found
    python experiments/phase5_check.py --reps 900 901  # only these reps

For each session it checks that the gateway applied the planned settings
(stages, client share, escalation, context, allow-list), that the expected
files exist, that the resource log covers the session, that the Pi did not
throttle, and that Pi A and Pi B logs are present. With results/cloud/uplink.jsonl
present it also counts context-tagged messages for context runs. It reads
results only and changes nothing.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from experiments import plan  # noqa: E402

GW = REPO / "results" / "gateway"
CL = REPO / "results" / "client"
CLOUD = REPO / "results" / "cloud" / "uplink.jsonl"


def _fw_events(path: Path) -> dict:
    counts: dict[str, int] = {}
    if not path.exists():
        return counts
    with gzip.open(path, "rt") as fh:
        for line in fh:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            counts[ev.get("event", "?")] = counts.get(ev.get("event", "?"), 0) + 1
    return counts


def _cloud_ctx(t0: int, t1: int) -> dict:
    risks: dict[str, int] = {}
    if not CLOUD.exists():
        return risks
    with CLOUD.open() as fh:
        for line in fh:
            if '"admission_risk"' not in line:
                continue
            rec = json.loads(line)
            if rec.get("event") == "accept" and t0 <= int(rec.get("t_ns", 0)) <= t1:
                risks[rec["admission_risk"]] = risks.get(rec["admission_risk"], 0) + 1
    return risks


def check(sdir: Path) -> tuple[str, list[str], list[str]]:
    fails: list[str] = []
    warns: list[str] = []
    meta = json.loads((sdir / "meta.json").read_text())
    run_id = meta["run"]
    want = plan.RUNS[run_id]
    fw = meta.get("fw_settings", {})
    gw = meta.get("gw_settings", {})
    stages = meta.get("stages", {})

    def expect(cond: bool, msg: str) -> None:
        if not cond:
            fails.append(msg)

    # settings
    expect(stages == {"stage1": want["stage1"], "stage2": want["stage2"]}, f"stages {stages}")
    gamma = want["fw_overrides"].get("FW_MIN_CLIENT_SHARE", plan.FIXED_FW_SETTINGS["FW_MIN_CLIENT_SHARE"])
    expect(fw.get("FW_MIN_CLIENT_SHARE") == gamma, f"client share {fw.get('FW_MIN_CLIENT_SHARE')} != {gamma}")
    esc = plan.ESCALATION_SETTINGS["FW_ESCALATE_AFTER_N"] if want["escalate"] else "0"
    expect(fw.get("FW_ESCALATE_AFTER_N") == esc, f"escalate N {fw.get('FW_ESCALATE_AFTER_N')} != {esc}")
    if want["escalate"]:
        prot = want["fw_overrides"].get("FW_ESCALATE_PROTECT", plan.ESCALATION_SETTINGS["FW_ESCALATE_PROTECT"])
        expect(fw.get("FW_ESCALATE_PROTECT") == prot, f"protect {fw.get('FW_ESCALATE_PROTECT')} != {prot}")
    expect(bool(fw.get("FW_CONTEXT_FILE")) == want["context"], "FW_CONTEXT_FILE does not match plan")
    expect(bool(gw.get("GW_CONTEXT_FILE")) == want["context"], "GW_CONTEXT_FILE does not match plan")
    allow = [ip for ip in fw.get("FW_ALLOW_IPS", "").split(",") if ip]
    if not want["allow_list"]:
        expect(not allow, f"allow-list should be empty, got {allow}")
    expect(fw.get("FW_BLOCK_VERDICT") == ("true" if want["block"] else "false"), "IPS/IDS mode")
    for w in meta.get("warnings", []):
        fails.append(f"agent warning: {w}")

    # files
    def has(name: str) -> bool:
        p = sdir / name
        return p.exists() and p.stat().st_size > 0

    for name, on, what in (("firewall.jsonl.gz", want["stage1"], "firewall log"),
                           ("reencrypt_metrics.csv", want["stage2"], "Stage 2 CSV")):
        if on and not has(name):
            fails.append(f"{what} missing ({name})")
        if not on and has(name):
            fails.append(f"{what} present although the stage was off")
    if want["context"]:
        expect(has("context.json"), "context.json missing")
    events = _fw_events(sdir / "firewall.jsonl.gz")
    if want["escalate"] and want["stage1"]:
        if not events.get("address_escalated"):
            warns.append("no address_escalated event")
    if not want["escalate"] and events.get("address_escalated"):
        fails.append("escalation fired in a run without escalation")

    # resources
    dur = (meta["stop_wall_ns"] - meta["start_wall_ns"]) / 1e9
    res = sdir / "resources.csv"
    if not res.exists():
        fails.append("resources.csv missing")
    else:
        rows = list(csv.DictReader(res.open()))
        if len(rows) < 0.9 * dur:
            fails.append(f"resources.csv {len(rows)} rows for {dur:.0f} s")
        for name, on in (("firewall", want["stage1"]), ("gateway", want["stage2"])):
            seen = sum(1 for r in rows if r.get(f"{name}_cpu_pct"))
            if on and seen < 0.9 * len(rows):
                fails.append(f"{name} CPU logged in {seen}/{len(rows)} rows")
            if not on and seen:
                fails.append(f"{name} was running in a run with it off")
        thr = {r["throttled"] for r in rows if r.get("throttled")}
        if thr - {"0x0"}:
            warns.append(f"throttled flags {sorted(thr)}")
        if not any(r.get("temp_c") for r in rows):
            warns.append("no temperature readings")

    # clients
    cdir = CL / sdir.name
    fps = {"gateway": meta.get("code_fingerprint")}
    if not (cdir / "meta.json").exists():
        fails.append("Pi A client results missing (pull them)")
    else:
        cmeta = json.loads((cdir / "meta.json").read_text())
        if not cmeta.get("completed", False):
            fails.append("Pi A did not finish this session (completed=false): rerun the block command")
        fps["Pi A"] = cmeta.get("code_fingerprint")
    pmeta = cdir / "peers" / "pi2" / "meta.json"
    if not pmeta.exists():
        fails.append("Pi B results missing under peers/pi2")
    else:
        fps["Pi B"] = json.loads(pmeta.read_text()).get("code_fingerprint")
    if len(set(fps.values())) > 1:
        fails.append(f"code differs between machines: {fps}")

    # cloud context tags
    if want["context"] and want["stage2"] and CLOUD.exists():
        risks = _cloud_ctx(meta["start_wall_ns"] - 5_000_000_000, meta["stop_wall_ns"] + 30_000_000_000)
        if not risks:
            fails.append("no context-tagged messages at the cloud in this window")
        else:
            warns.append(f"cloud context tags {risks}")
    return run_id, fails, warns


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reps", type=int, nargs="*", help="only these reps")
    args = ap.parse_args()

    sessions = []
    for sdir in sorted(GW.glob("*_rep*")):
        run, _, rep = sdir.name.partition("_rep")
        if run in plan.PHASE5_RUNS and rep.isdigit() and (not args.reps or int(rep) in args.reps):
            sessions.append(sdir)
    print(f"plan {plan.PLAN_ID}; {len(sessions)} Phase 5 sessions")
    if not CLOUD.exists():
        print("(results/cloud/uplink.jsonl not found: cloud context counts skipped)")

    bad = 0
    for sdir in sessions:
        if not (sdir / "meta.json").exists():
            print(f"FAIL {sdir.name}: no meta.json (session interrupted?)")
            bad += 1
            continue
        _, fails, warns = check(sdir)
        status = "FAIL" if fails else ("WARN" if warns else "ok  ")
        bad += bool(fails)
        print(f"{status} {sdir.name}")
        for m in fails:
            print(f"       - {m}")
        for m in warns:
            print(f"       ~ {m}")
    print(f"\n{len(sessions) - bad}/{len(sessions)} sessions pass")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
