"""
plan.py — Labelled live-evaluation plan (paper Section "Labelled Live Detection").

Shared by experiments/gateway_agent.py (gateway Pi) and
experiments/client_runner.py (client Pi). Edit here, commit, pull on both Pis.

Runs (two-Pi paper baseline)
  R1  benign only                     IDS
  R2  each attack alone (sequential)  IDS
  R3  benign + attacks                IDS
  R4  benign + attacks                IPS, gateway-local clients allow-listed
  R5  benign + attacks                IPS, no allow-list

Phase 4 (three-Pi + cloud). Use --first-rep 20+ for a clean campaign. Never reuse reps 6–9.
  Pi B is never idle: benign load on E1, attacks on E2–E5.
  PLAN_ID below must print on Pi A; if you still see pi_b=off, your tree is stale — git fetch && reset.
  E1  Pi A benign; Pi B benign;                         IPS + allow-list + cloud
  E2  Pi A benign; Pi B attacks-all;                    IDS + cloud
  E3  Pi A benign; Pi B attacks-all;                    IPS + allow-list + cloud
  E4  Pi A benign+attacks-slice-a; Pi B attacks-slice-b; IDS + cloud
  E5  Pi A benign+attacks-slice-a; Pi B attacks-slice-b; IPS + allow-list + cloud

E4/E5 partition ATTACKS so the combined schedule matches one full pass (E2/E3 volume).

Phase 5 (live validation, docs/phase5_runbook.md). Reported reps 93–95; dry runs 900+.
  A0–A3  E1 load; stage ablation: none / IPS only / PQC only / both
  P1–P5  E1–E5 with the admission context on; escalation on in P3, P5, P5N (P5N: protection off)
  G0/G3  E3 topology, IPS, no allow-list; client share γ = 0 / 0.3
  I0     idle baseline: Mosquitto only, no clients, 300 s (first in every A rep)
  Run a whole block with  client_runner.py --block A|P|G [--dry-run]  (order below).
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

# Bump when Phase 4 pi_b roles change so Pis can confirm they pulled the right tip.
PLAN_ID = "phase5-live-validation-v1"

CONTROL_PORT = 9100
BEACON_PORT = 9101
BEACON_MAGIC = "pi_sim_gateway_agent"
MQTT_PORT = 1883

# Applied by the gateway agent in every session, overriding .env.
FIXED_FW_SETTINGS = {
    "FW_MIN_PKTS_CLASSIFY": "3",
    "FW_CLASSIFY_EVERY_N_PKTS": "20",
    "FW_FLOW_TIMEOUT_S": "10",
    "FW_ATTACK_THRESHOLD": "0.5",
    "FW_BLOCK_TTL_S": "0",
    "FW_VERBOSE_PACKET_LOGS": "false",
    "FW_JSON_EVENT_LOGS": "true",
    "FW_MIN_CLIENT_SHARE": "0.3",
    "FW_CLIENT_SHARE_BY": "bytes",
    "FW_BLOCK_AFTER_N": "2",
}

# The gateway's own subscriber connects over loopback.
INFRA_ALLOW_IPS = ["127.0.0.1"]

BENIGN_CLIENTS = [
    ("steady",     ["steady", "--interval", "2"]),
    ("subscriber", ["subscriber", "--qos", "1"]),
    ("mixed",      ["mixed", "--min-interval", "1", "--max-interval", "3", "--idle-prob", "0.05"]),
    ("burst",      ["burst", "--burst-min", "3", "--burst-max", "8", "--rate", "5",
                    "--idle-min", "5", "--idle-max", "15"]),
]

# (name, run_attack.py args, needs_root). All target the broker port 1883.
# Replay is excluded (no benign capture file); ICMP never reaches Stage 1.
# Publish flood ~80 pkt/s (CIC median 74-90). UDP floods use CIC's 50-byte frames
# (8-byte payload) at 500 pkt/s total, below CIC's ~20k pkt/s, which the Python
# NFQUEUE path on the gateway Pi cannot absorb.
ATTACKS = [
    ("flood",              ["flood", "--rate", "40"], False),
    ("malformed",          ["malformed", "--rate", "1"], False),
    ("slowloris",          ["slowloris", "--mode", "hold", "--connections", "5"], False),
    ("connect_flood",      ["connect_flood", "--mode", "serial", "--rate", "1"], False),
    ("connect_flood_ddos", ["connect_flood", "--mode", "parallel", "--threads", "5", "--rate", "1"], False),
    ("port_scan",          ["port_scan", "--mode", "port_scan", "--rate", "1",
                            "--start", "1870", "--end", "1900"], False),
    ("vul_scan",           ["port_scan", "--mode", "vul_scan", "--rate", "1"], False),
    ("udp_flood",          ["udp_flood", "--mode", "dos", "--rate", "500", "--payload", "8"], False),
    ("udp_flood_ddos",     ["udp_flood", "--mode", "ddos", "--threads", "5", "--rate", "100",
                            "--payload", "8"], False),
    ("syn_flood",          ["syn_flood", "--mode", "dos", "--rate", "1"], True),
]

RUNS = {
    "R1": {"benign": True,  "attacks": False, "block": False, "allow_list": False},
    "R2": {"benign": False, "attacks": True,  "block": False, "allow_list": False},
    "R3": {"benign": True,  "attacks": True,  "block": False, "allow_list": False},
    "R4": {"benign": True,  "attacks": True,  "block": True,  "allow_list": True},
    "R5": {"benign": True,  "attacks": True,  "block": True,  "allow_list": False},
    # Phase 4 — Pi B role is enforced by extra_client flags, not by the agent.
    # pi_b: benign | attacks_all | attacks_b  (never "off" in this matrix)
    "E1": {"benign": True,  "attacks": False, "block": True,  "allow_list": True,
           "attack_slice": "none", "pi_b": "benign"},
    "E2": {"benign": True,  "attacks": False, "block": False, "allow_list": False,
           "attack_slice": "none", "pi_b": "attacks_all"},
    "E3": {"benign": True,  "attacks": False, "block": True,  "allow_list": True,
           "attack_slice": "none", "pi_b": "attacks_all"},
    "E4": {"benign": True,  "attacks": True,  "block": False, "allow_list": False,
           "attack_slice": "a", "pi_b": "attacks_b"},
    "E5": {"benign": True,  "attacks": True,  "block": True,  "allow_list": True,
           "attack_slice": "a", "pi_b": "attacks_b"},
}

# ── Phase 5 ───────────────────────────────────────────────────────────────────
# Escalation and the admission context were off in reps 90–92. These runs turn
# them on live, add the stage ablation (A*) and the attribution pair (G*).
# The gateway agent clears both features unless a run asks for them, applies
# ESCALATION_SETTINGS when "escalate" is set, then the run's fw_overrides.
ESCALATION_SETTINGS = {
    "FW_ESCALATE_AFTER_N": "5",
    "FW_ESCALATE_WINDOW_S": "60",
    "FW_ESCALATE_PROTECT": "true",
    "FW_PROTECT_AFTER": "3",
}


def _phase5(base: str, **kw) -> dict:
    cfg = {**RUNS[base], "base": base, "stage1": True, "stage2": True,
           "context": False, "escalate": False, "monitor": True, "fw_overrides": {}}
    cfg.update(kw)
    return cfg


RUNS.update({
    "A0": _phase5("E1", stage1=False, stage2=False),
    "A1": _phase5("E1", stage2=False),
    "A2": _phase5("E1", stage1=False),
    "A3": _phase5("E1"),
    "P1": _phase5("E1", context=True),
    "P2": _phase5("E2", context=True),
    "P3": _phase5("E3", context=True, escalate=True),
    "P4": _phase5("E4", context=True),
    "P5": _phase5("E5", context=True, escalate=True),
    "P5N": _phase5("E5", context=True, escalate=True,
                   fw_overrides={"FW_ESCALATE_PROTECT": "false"}),
    "G0": _phase5("E3", allow_list=False, fw_overrides={"FW_MIN_CLIENT_SHARE": "0"}),
    "G3": _phase5("E3", allow_list=False),
})

RUNS["I0"] = {"benign": False, "attacks": False, "block": False, "allow_list": False,
              "attack_slice": "none", "pi_b": "idle", "base": "idle", "window_s": 300,
              "stage1": False, "stage2": False, "context": False, "escalate": False,
              "monitor": True, "fw_overrides": {}}

PHASE5_RUNS = ("I0", "A0", "A1", "A2", "A3", "P1", "P2", "P3", "P4", "P5", "P5N", "G0", "G3")
PHASE5_REPS = (93, 94, 95)
PHASE5_DRY_REP = 900          # dry runs use the rep-93 order with this rep number
PHASE5_COOLDOWN_S = 120       # pause between sessions of a block (gateway cools down)
# Fixed, pre-randomised order per block and rep (39 sessions in all).
PHASE5_ORDER = {
    "A": {93: ["I0", "A2", "A0", "A3", "A1"],
          94: ["I0", "A1", "A3", "A0", "A2"],
          95: ["I0", "A0", "A2", "A1", "A3"]},
    "P": {93: ["P1", "P5N", "P3", "P5", "P2", "P4"],
          94: ["P4", "P2", "P1", "P5", "P3", "P5N"],
          95: ["P5N", "P5", "P1", "P4", "P3", "P2"]},
    "G": {93: ["G3", "G0"],
          94: ["G0", "G3"],
          95: ["G3", "G0"]},
}

# ── Phase 5 follow-up, block Q (reps 96–98) ──────────────────────────────────
# Two controls the reviewers asked for, in the Phase 5 setup:
#   X3, X5   P3 and P5 without escalation: per-connection IPS in the same campaign.
#   Q5, Q5N  P5 and P5N in which Pi A's steady publisher disconnects once, at
#            RECONNECT_AT_S after it starts, and reconnects. Every attempt binds its
#            own logged client port (from RECONNECT_PORT_BASE up, below the kernel's
#            ephemeral range), so a refused benign attempt is labelled benign.
RECONNECT_AT_S = 280
RECONNECT_PORT_BASE = 20001
RUNS.update({
    "X3": _phase5("E3", context=True),
    "X5": _phase5("E5", context=True),
    "Q5": _phase5("E5", context=True, escalate=True, reconnect_at_s=RECONNECT_AT_S),
    "Q5N": _phase5("E5", context=True, escalate=True, reconnect_at_s=RECONNECT_AT_S,
                   fw_overrides={"FW_ESCALATE_PROTECT": "false"}),
})
PHASE5Q_RUNS = ("X3", "X5", "Q5", "Q5N")
PHASE5Q_REPS = (96, 97, 98)
PHASE5Q_DRY_REP = 901         # dry runs of block Q use the rep-96 order with this rep number
PHASE5_ALL_RUNS = PHASE5_RUNS + PHASE5Q_RUNS
# Pre-randomised (random.Random(20261218).shuffle per rep).
PHASE5_ORDER["Q"] = {96: ["Q5", "X5", "X3", "Q5N"],
                     97: ["Q5N", "X5", "X3", "Q5"],
                     98: ["X3", "X5", "Q5", "Q5N"]}
PHASE5_BLOCK_REPS = {"A": PHASE5_REPS, "P": PHASE5_REPS, "G": PHASE5_REPS, "Q": PHASE5Q_REPS}

# Code that must be identical on the gateway, Pi A and Pi B. Results commits do
# not change it; a stale or locally edited checkout does.
_CODE_PATHS = ("experiments/plan.py", "experiments/client_runner.py", "experiments/extra_client.py",
               "experiments/gateway_agent.py", "experiments/resource_monitor.py",
               "experiments/results_fs.py", "firewall", "gateway", "shared", "device_hop",
               "benign_clients", "attack_clients", "cloud")
_REPO = Path(__file__).resolve().parents[1]
# Model files Stage 1 loads; a different model would change every verdict.
_DATA_FILES = ("firewall/lightgbm_model.txt", "firewall/standard_scaler.pkl",
               "firewall/feature_columns.json", "firewall/label_encoder.pkl")


def code_files() -> list[Path]:
    try:
        out = subprocess.run(["git", "ls-files", "-z", "--", *_CODE_PATHS], cwd=_REPO,
                             capture_output=True, text=True, timeout=10, check=True).stdout
        files = [f for f in out.split("\0") if f.endswith(".py")]
    except (OSError, subprocess.SubprocessError):
        files = [str(p.relative_to(_REPO)) for c in _CODE_PATHS for p in
                 ([_REPO / c] if c.endswith(".py") else sorted((_REPO / c).rglob("*.py")))]
    files += list(_DATA_FILES)
    return [_REPO / f for f in sorted(set(files)) if (_REPO / f).is_file()]


def code_fingerprint() -> str:
    """Short hash of the experiment code as it is on disk (tracked .py files)."""
    h = hashlib.sha256()
    for f in code_files():
        h.update(str(f.relative_to(_REPO)).encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()[:12]

# Timing (seconds). Gap must exceed FW_FLOW_TIMEOUT_S so attack windows do not overlap.
BENIGN_ONLY_S = 600
ATTACK_S = 60
GAP_S = 20
WARMUP_S = 20
DRAIN_S = 15
# Extra seconds Pi A keeps the session up so Pi B can join and finish its attack pass.
PEER_JOIN_SLACK_S = 45


def session_name(run_id: str, rep: int) -> str:
    return f"{run_id}_rep{rep}"


# Repetitions reported in the paper. Reps 1-5 were development trials
# (rules and attack rates were chosen on them); rep 10 was interrupted.
PAPER_REPS = (6, 7, 8, 9)

# Phase 4 three-Pi + cloud matrix (separate from PAPER_REPS).
PHASE4_REPS = (12, 13, 14)
PHASE4_RUNS = ("E1", "E2", "E3", "E4", "E5")
# Reps reported in the journal (E1–E5). Never start a session with these numbers.
JOURNAL_REPS = (90, 91, 92)
REPORTED_REPS = PAPER_REPS + JOURNAL_REPS


def has_pi_b(run_id: str) -> bool:
    """True for three-Pi runs (Phase 4 and 5), where Pi B joins every session."""
    return "pi_b" in RUNS[run_id]


def is_paper_session(name: str) -> bool:
    run, _, rep = name.partition("_rep")
    return run in ("R1", "R2", "R3", "R4", "R5") and rep.isdigit() and int(rep) in PAPER_REPS


def is_phase4_session(name: str) -> bool:
    run, _, rep = name.partition("_rep")
    return run in PHASE4_RUNS and rep.isdigit() and int(rep) in PHASE4_REPS


def attack_slice(which: str) -> list:
    """Return a subset of ATTACKS.

    all  — full list (Pi B on E2/E3)
    a/b  — disjoint partition; a∪b = all, a∩b = ∅ (E4/E5 multi-source, same total volume)
    none — empty
    """
    which = (which or "all").lower()
    if which in ("none", "off", "-"):
        return []
    if which == "all":
        return list(ATTACKS)
    if which == "a":
        return [ATTACKS[i] for i in range(len(ATTACKS)) if i % 2 == 0]
    if which == "b":
        return [ATTACKS[i] for i in range(len(ATTACKS)) if i % 2 == 1]
    raise ValueError(f"Unknown attack slice {which!r}; use all|a|b|none")


def attacks_for_run(run_id: str, available: list | None = None) -> list:
    """Pi A attack list for this run, filtered by root availability if given."""
    cfg = RUNS[run_id]
    if not cfg.get("attacks"):
        return []
    wanted = attack_slice(cfg.get("attack_slice", "all"))
    if available is None:
        return wanted
    names = {a[0] for a in wanted}
    return [a for a in available if a[0] in names]


def pi_b_extra_args(run_id: str) -> list[str]:
    """CLI args for experiments/extra_client.py for this Phase 4 run (after --tag)."""
    role = RUNS[run_id].get("pi_b", "benign")
    if role in ("off", "idle"):
        return []
    if role == "benign":
        # Default extra_client: benign publishers only (no --attacks*).
        return []
    if role == "attacks_all":
        return ["--attacks-only", "--attack-slice", "all"]
    if role == "attacks_b":
        return ["--attacks-only", "--attack-slice", "b"]
    raise ValueError(f"Unknown pi_b role {role!r} for {run_id}")


def pi_b_traffic_mode(run_id: str) -> dict:
    """How extra_client --auto should behave for this run.

    Returns dict with keys: role, do_benign, do_attacks, attack_slice.
    """
    role = RUNS[run_id].get("pi_b", "benign")
    if role in ("off", "idle"):
        return {"role": role, "do_benign": False, "do_attacks": False, "attack_slice": "all"}
    if role == "benign":
        return {"role": role, "do_benign": True, "do_attacks": False, "attack_slice": "all"}
    if role == "attacks_all":
        return {"role": role, "do_benign": False, "do_attacks": True, "attack_slice": "all"}
    if role == "attacks_b":
        return {"role": role, "do_benign": False, "do_attacks": True, "attack_slice": "b"}
    raise ValueError(f"Unknown pi_b role {role!r} for {run_id}")


def pi_b_attack_duration_s(run_id: str) -> int:
    """Wall seconds Pi B needs for its attack schedule (ATTACK_S+GAP_S per attack)."""
    mode = pi_b_traffic_mode(run_id)
    if not mode["do_attacks"]:
        return 0
    n = len(attack_slice(mode["attack_slice"]))
    return n * (ATTACK_S + GAP_S)


def phase4_benign_window_s(run_id: str) -> int:
    """How long Pi A should keep a benign-only session alive.

    E2/E3: Pi B runs attacks-all (~13+ min) while Pi A is benign-only. The
    session must outlive Pi B's attack pass or the agent stop kills Pi B.
    """
    wait = RUNS[run_id].get("window_s", BENIGN_ONLY_S)
    peer = pi_b_attack_duration_s(run_id)
    if peer:
        wait = max(wait, peer + PEER_JOIN_SLACK_S)
    return wait


if __name__ == "__main__":
    import sys
    if "--fingerprint" in sys.argv:
        print(f"PLAN_ID={PLAN_ID}  code={code_fingerprint()}")
        if "-v" in sys.argv:  # per-file hashes, to diff two machines
            for f in code_files():
                print(hashlib.sha256(f.read_bytes()).hexdigest()[:12], f.relative_to(_REPO))
