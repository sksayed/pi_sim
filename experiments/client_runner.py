#!/usr/bin/env python3
"""
client_runner.py — Client-Pi side of the labelled live evaluation.

Start experiments/gateway_agent.py on the gateway Pi first, then:

    sudo .venv/bin/python experiments/client_runner.py
    sudo .venv/bin/python experiments/client_runner.py --runs R1 --reps 1

The gateway is found automatically (UDP broadcast, then a scan of the local
/24 network); pass --gateway <IP> to skip that.

Root is needed only for syn_flood; without it, syn_flood is skipped.

For each session it asks the gateway to start, runs the benign clients and/or
the attack schedule from plan.py, waits for the firewall to drain, and asks
the gateway to stop. Ground truth goes to results/client/<session>/:

  benign_conns.csv   every benign MQTT connection with its local port
  benign_sends.csv   every benign publish (device_id, seq)
  attack_windows.csv start/end wall time of each attack
  meta.json          plan, clock offset to the gateway, client IP
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from experiments import plan  # noqa: E402
from experiments.results_fs import chown_results_to_invoker, ensure_results_dir  # noqa: E402

VENV_PYTHON = REPO_ROOT / ".venv" / "bin" / "python"
PYTHON = str(VENV_PYTHON if VENV_PYTHON.exists() else Path(sys.executable))
RESULTS_DIR = REPO_ROOT / "results" / "client"
IS_ROOT = os.geteuid() == 0


def _call(gateway: str, req: dict, timeout: float = 120.0) -> dict:
    with socket.create_connection((gateway, plan.CONTROL_PORT), timeout=timeout) as s:
        s.sendall((json.dumps(req) + "\n").encode())
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    resp = json.loads(data.decode())
    if not resp.get("ok"):
        raise RuntimeError(f"gateway refused {req.get('cmd')}: {resp.get('error')}")
    return resp


def _clock_offset_ns(gateway: str) -> int:
    """Gateway clock minus client clock, in nanoseconds (median of 5 pings)."""
    from shared.clock_sync import measure_offset_ns

    offset_ns, _rtt_ns = measure_offset_ns(gateway, plan.CONTROL_PORT, timeout=10)
    return offset_ns


def _clock_offset(gateway: str) -> float:
    """Gateway clock minus client clock, in seconds."""
    return _clock_offset_ns(gateway) / 1e9


def _listen_for_beacon(timeout_s: float) -> str | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("", plan.BEACON_PORT))
        s.settimeout(1.0)
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            try:
                data, (ip, _) = s.recvfrom(4096)
            except socket.timeout:
                continue
            try:
                if json.loads(data.decode()).get("magic") == plan.BEACON_MAGIC:
                    return ip
            except (ValueError, UnicodeDecodeError):
                continue
    return None


def _scan_subnet() -> str | None:
    from concurrent.futures import ThreadPoolExecutor

    try:
        own = _local_ip_towards("8.8.8.8")
    except OSError:
        own = subprocess.run(["hostname", "-I"], capture_output=True, text=True).stdout.split()[0]
    prefix = own.rsplit(".", 1)[0]

    def probe(host: str) -> str | None:
        try:
            if _call(host, {"cmd": "ping"}, timeout=0.7):
                return host
        except (OSError, ValueError, RuntimeError):
            return None
        return None

    hosts = [f"{prefix}.{i}" for i in range(1, 255) if f"{prefix}.{i}" != own]
    with ThreadPoolExecutor(max_workers=64) as pool:
        for found in pool.map(probe, hosts):
            if found:
                return found
    return None


def find_gateway() -> str | None:
    print(f"[CLIENT] Looking for the gateway agent (broadcast on UDP {plan.BEACON_PORT}) ...")
    ip = _listen_for_beacon(30)
    if ip:
        return ip
    print("[CLIENT] No broadcast heard; scanning the local network ...")
    return _scan_subnet()


def _local_ip_towards(gateway: str) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((gateway, plan.MQTT_PORT))
        return s.getsockname()[0]


def _stop_session(gateway: str, session: str, tries: int = 6) -> bool:
    """Ask the agent to stop the session; retry through short network drops.

    True once a stop succeeds, or when a stop whose reply was lost in transit is
    followed by the agent reporting the session gone. A refused stop (the agent
    has no such session, e.g. it was restarted) is not a stop: False."""
    for i in range(tries):
        try:
            _call(gateway, {"cmd": "stop", "session": session})
            return True
        except RuntimeError as exc:
            print(f"[CLIENT] stop {session} refused ({exc})")
            return False
        except (OSError, ValueError) as exc:
            print(f"[CLIENT] stop {session} failed ({exc}); attempt {i + 1}/{tries}")
        time.sleep(5)
        try:
            st = _call(gateway, {"cmd": "ping"}, timeout=10)
            if st.get("session") != session:
                return True
        except (OSError, ValueError, RuntimeError):
            pass
    return False


def _launch(args: list[str], log_path: Path, env: dict) -> subprocess.Popen:
    return subprocess.Popen(
        args, cwd=REPO_ROOT, env=env,
        stdout=open(log_path, "w"), stderr=subprocess.STDOUT,
        preexec_fn=os.setsid,
    )


def _kill(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except ProcessLookupError:
        pass


def _session_done(session: str) -> bool:
    """True if Pi A finished this session (meta.json without completed=false)."""
    p = RESULTS_DIR / session / "meta.json"
    if not p.exists():
        return False
    try:
        return bool(json.loads(p.read_text()).get("completed", True))
    except ValueError:
        return False


def run_session(gateway: str, run_id: str, rep: int, available_attacks: list, fp: str = "") -> None:
    run = plan.RUNS[run_id]
    session = plan.session_name(run_id, rep)
    out = RESULTS_DIR / session
    if _session_done(session):
        raise RuntimeError(
            f"{session} already has meta.json — refusing to overwrite. "
            "Choose a free --first-rep (Phase 4 uses 12+; never 6–9)."
        )
    if out.exists():
        # An interrupted attempt: keep it aside, then run the session again.
        aside = RESULTS_DIR / "_aborted" / f"{session}-{time.strftime('%Y%m%d-%H%M%S')}"
        aside.parent.mkdir(parents=True, exist_ok=True)
        out.rename(aside)
        print(f"[CLIENT] moved interrupted {session} to {aside}")
    attacks = plan.attacks_for_run(run_id, available_attacks)
    ensure_results_dir(out)
    for name, header in (
        ("benign_conns.csv", "ts_unix_ns,client,device_id,local_ip,local_port"),
        ("benign_sends.csv", "ts_unix_ns,client,device_id,seq,qos,rc,msg_id"),
        ("attack_windows.csv", "attack,start_wall_ns,end_wall_ns"),
    ):
        (out / name).write_text(header + "\n")

    env = {**os.environ, "GATEWAY_IP": gateway, "GATEWAY_PORT": str(plan.MQTT_PORT),
           "BENIGN_LOG_DIR": str(out), "PYTHONUNBUFFERED": "1",
           "BENIGN_STEADY_DEVICE_ID": "pi1-steady",
           "BENIGN_MIXED_DEVICE_ID": "pi1-mixed",
           "BENIGN_BURST_DEVICE_ID": "pi1-burst"}
    if run.get("reconnect_at_s"):
        env["BENIGN_STEADY_RECONNECT_AT_S"] = str(run["reconnect_at_s"])
        env["BENIGN_STEADY_RECONNECT_PORT"] = str(plan.RECONNECT_PORT_BASE)

    pi_b = run.get("pi_b", "benign")
    print(f"\n[CLIENT] ===== {session}  benign={run['benign']}  attacks={run['attacks']}  "
          f"slice={run.get('attack_slice', 'all')}  IPS={run['block']}  "
          f"allow_list={run['allow_list']}  pi_b={pi_b} =====")
    if pi_b not in ("off", "idle", None, ""):
        extra = " ".join(plan.pi_b_extra_args(run_id))
        cmd = (f"sudo .venv/bin/python experiments/extra_client.py --tag pi2 "
               f"--session {session}" + (f" {extra}" if extra else ""))
        print(f"[CLIENT] Pi B (manual one-shot):  {cmd}")
        print("[CLIENT] Pi B (auto matrix):      sudo .venv/bin/python "
              "experiments/extra_client.py --tag pi2 --auto")
    else:
        print("[CLIENT] Pi B: leave idle for this session.")
    offset_ns = _clock_offset_ns(gateway)
    env["BENIGN_CLOCK_OFFSET_NS"] = str(offset_ns)
    _call(gateway, {"cmd": "start", "session": session, "run": run_id, "rep": rep,
                    "gateway_ip": gateway, "fp": fp})
    meta = {
        "session": session, "run": run_id, "rep": rep, "run_config": run,
        "gateway_ip": gateway, "client_ip": _local_ip_towards(gateway),
        "client_host": socket.gethostname(),
        "clock_offset_s": offset_ns / 1e9,
        "clock_offset_ns": offset_ns,
        "attacks": [a[0] for a in attacks],
        "attack_slice": run.get("attack_slice", "all"),
        "pi_b": pi_b,
        "timing": {"benign_only_s": plan.BENIGN_ONLY_S, "attack_s": plan.ATTACK_S,
                   "gap_s": plan.GAP_S, "warmup_s": plan.WARMUP_S, "drain_s": plan.DRAIN_S},
        "plan_id": plan.PLAN_ID,
        "code_fingerprint": fp,
        "start_wall_ns": time.time_ns(),
    }

    benign_procs = []
    attack_proc = None
    completed = False
    try:
        if run["benign"]:
            for name, args in plan.BENIGN_CLIENTS:
                benign_procs.append(_launch(
                    [PYTHON, "benign_clients/run_benign.py", *args], out / f"benign_{name}.log", env))
                time.sleep(0.5)
            print(f"[CLIENT] benign clients running; warm-up {plan.WARMUP_S}s")
            time.sleep(plan.WARMUP_S)

        if run["attacks"]:
            for i, (name, args, _) in enumerate(attacks, 1):
                print(f"[CLIENT] attack {i}/{len(attacks)}: {name} for {plan.ATTACK_S}s")
                t_start = time.time_ns()
                attack_proc = _launch([PYTHON, "attack_clients/run_attack.py", *args],
                                      out / f"attack_{name}.log", env)
                time.sleep(plan.ATTACK_S)
                _kill(attack_proc)
                with open(out / "attack_windows.csv", "a") as f:
                    f.write(f"{name},{t_start},{time.time_ns()}\n")
                time.sleep(plan.GAP_S)
            # E4/E5: Pi B may have started later; hold until peer attack budget elapses.
            peer_s = plan.pi_b_attack_duration_s(run_id)
            used = len(attacks) * (plan.ATTACK_S + plan.GAP_S)
            extra = peer_s + plan.PEER_JOIN_SLACK_S - used
            if extra > 0:
                print(f"[CLIENT] waiting {extra}s so Pi B can finish its attack pass")
                time.sleep(extra)
        else:
            wait_s = plan.phase4_benign_window_s(run_id) if plan.has_pi_b(run_id) \
                else plan.BENIGN_ONLY_S
            peer_s = plan.pi_b_attack_duration_s(run_id) if plan.has_pi_b(run_id) else 0
            if peer_s:
                print(f"[CLIENT] benign window {wait_s}s "
                      f"(covers Pi B attack budget {peer_s}s + slack)")
            else:
                print(f"[CLIENT] {'benign only' if run['benign'] else 'idle'} for {wait_s}s")
            time.sleep(wait_s)
        completed = True
    finally:
        for proc in benign_procs + ([attack_proc] if attack_proc else []):
            _kill(proc)       # an attack has no duration of its own; never leave one running
        print(f"[CLIENT] draining {plan.DRAIN_S}s")
        time.sleep(plan.DRAIN_S)
        meta["stop_wall_ns"] = time.time_ns()
        stopped = _stop_session(gateway, session)
        # A session counts as done only once the gateway has closed it, so a
        # failed stop makes the block command run it again.
        meta["completed"] = completed and stopped
        meta["gateway_stopped"] = stopped
        (out / "meta.json").write_text(json.dumps(meta, indent=2))
        print(f"[CLIENT] ===== {session} saved to {out} =====")


def _estimate_minutes(runs: list[str], n_attacks: int, reps: int) -> float:
    per = 0.0
    for r in runs:
        cfg = plan.RUNS[r]
        t = plan.WARMUP_S if cfg["benign"] else 0
        if cfg["attacks"]:
            used = n_attacks * (plan.ATTACK_S + plan.GAP_S)
            peer = plan.pi_b_attack_duration_s(r) if plan.has_pi_b(r) else 0
            t += max(used, peer + plan.PEER_JOIN_SLACK_S if peer else used)
        elif plan.has_pi_b(r):
            t += plan.phase4_benign_window_s(r)
        else:
            t += plan.BENIGN_ONLY_S
        per += t + plan.DRAIN_S + 25
    return per * reps / 60


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--gateway", help="Gateway Pi IP address (default: find it automatically)")
    parser.add_argument("--runs", default="R1,R2,R3,R4,R5")
    parser.add_argument("--reps", type=int, default=3)
    parser.add_argument("--first-rep", type=int, default=1)
    parser.add_argument("--block", choices=sorted(plan.PHASE5_ORDER),
                        help="Phase 5: run a whole block (A/P/G: reps 93-95, Q: 96-98) in the planned order; "
                             "finished sessions are skipped, so rerun the same command after a failure")
    parser.add_argument("--dry-run", action="store_true",
                        help="with --block: one rep in the order of the block's first rep, numbered --dry-rep")
    parser.add_argument("--dry-rep", type=int, default=plan.PHASE5_DRY_REP)
    args = parser.parse_args()

    if args.block:
        order = plan.PHASE5_ORDER[args.block]
        block_reps = plan.PHASE5_BLOCK_REPS[args.block]
        if args.dry_run:
            if args.dry_rep < plan.PHASE5_DRY_REP:
                print(f"[CLIENT] Dry runs use reps {plan.PHASE5_DRY_REP}+.")
                return 1
            schedule = [(args.dry_rep, r) for r in order[block_reps[0]]]
        else:
            schedule = [(rep, r) for rep in block_reps for r in order[rep]]
    else:
        names = [r.strip().upper() for r in args.runs.split(",") if r.strip()]
        schedule = [(rep, r) for rep in range(args.first_rep, args.first_rep + args.reps) for r in names]
    runs = list(dict.fromkeys(r for _, r in schedule))
    unknown = [r for r in runs if r not in plan.RUNS]
    if unknown:
        print(f"Unknown runs: {unknown}. Choose from {list(plan.RUNS)}")
        return 1
    phase5 = any(r in plan.PHASE5_ALL_RUNS for r in runs)

    three_pi = [r for r in runs if plan.has_pi_b(r)]
    if three_pi:
        bad = sorted({rep for rep, _ in schedule if rep in plan.REPORTED_REPS})
        if bad:
            print(f"[CLIENT] Refusing reported reps {bad} (paper {plan.PAPER_REPS}, "
                  f"journal {plan.JOURNAL_REPS}). Phase 5: --first-rep 93 (dry runs 900+).")
            return 1

    available = [a for a in plan.ATTACKS if IS_ROOT or not a[2]]
    skipped = [a[0] for a in plan.ATTACKS if a not in available]
    if skipped:
        print(f"[CLIENT] Not root: skipping {skipped}. Use sudo to include them.")

    if not args.gateway:
        args.gateway = find_gateway()
        if not args.gateway:
            print("[CLIENT] Could not find the gateway agent. Is gateway_agent.py running, "
                  "and are both Pis on the same hotspot?")
            return 1
        print(f"[CLIENT] Found gateway at {args.gateway}")

    try:
        resp = _call(args.gateway, {"cmd": "ping"}, timeout=10)
    except OSError as exc:
        print(f"[CLIENT] Cannot reach the gateway agent at {args.gateway}:{plan.CONTROL_PORT} ({exc}).")
        print("         Is gateway_agent.py running, and are both Pis on the same hotspot?")
        return 1
    print(f"[CLIENT] Gateway agent on {resp['host']} reachable.")
    fp = plan.code_fingerprint()
    todo = [(rep, r) for rep, r in schedule
            if not (args.block and _session_done(plan.session_name(r, rep)))]
    for rep, r in schedule:
        if (rep, r) not in todo:
            print(f"[CLIENT] {plan.session_name(r, rep)} already finished — skipping")
    minutes = sum(_estimate_minutes([r], len(plan.attacks_for_run(r, available)), 1) for _, r in todo)
    if phase5:
        minutes += max(len(todo) - 1, 0) * plan.PHASE5_COOLDOWN_S / 60
    print(f"[CLIENT] Plan: {len(todo)} sessions {[plan.session_name(r, rep) for rep, r in todo]} "
          f"— about {minutes:.0f} min")
    print(f"[CLIENT] plan.py PLAN_ID={getattr(plan, 'PLAN_ID', '?')}  code={fp}  "
          f"file={Path(plan.__file__).resolve()}")
    if phase5:
        try:
            pre = _call(args.gateway, {"cmd": "preflight", "runs": runs, "fp": fp}, timeout=30)
        except RuntimeError as exc:
            if "unknown cmd" in str(exc):
                print("[CLIENT] The gateway agent is older than this code: run scripts/safe_pull.sh "
                      "on the gateway and restart the agent.")
            else:
                print(f"[CLIENT] Preflight failed on the gateway: {exc}")
            return 1
        peers = ", ".join(f"{k} {v['ip']} code={v.get('fp')} seen {v['age_s']}s ago"
                          for k, v in pre.get("peers", {}).items()) or "none"
        print(f"[CLIENT] Preflight: gateway code={pre['gateway_fp']}  peers: {peers}")
        if pre["problems"]:
            print("[CLIENT] Not starting. Fix these first:")
            for p in pre["problems"]:
                print(f"         - {p}")
            return 1
        print("[CLIENT] Preflight passed.")
    for r in three_pi:
        pb = plan.RUNS[r].get("pi_b", "benign")
        extra = plan.pi_b_extra_args(r)
        hint = " ".join(extra) if extra else "(benign only — no --attacks flags)"
        print(f"[CLIENT] {r}: pi_b={pb}  {hint}")
        if r == "E1" and pb == "off":
            print("[CLIENT] ERROR: E1 still has pi_b=off — this checkout is stale.")
            print("         On Pi A run:  git fetch origin && git checkout origin/main -- "
                  "experiments/plan.py experiments/client_runner.py")
            return 1

    ensure_results_dir(RESULTS_DIR)
    try:
        for i, (rep, run_id) in enumerate(todo):
            if i and run_id in plan.PHASE5_ALL_RUNS:
                print(f"[CLIENT] cooling down {plan.PHASE5_COOLDOWN_S}s before the next session")
                time.sleep(plan.PHASE5_COOLDOWN_S)
            run_session(args.gateway, run_id, rep, available, fp)
    except KeyboardInterrupt:
        print("\n[CLIENT] Interrupted. Run the same command again to resume." if args.block
              else "\n[CLIENT] Interrupted.")
        return 1
    except (RuntimeError, OSError) as exc:
        print(f"\n[CLIENT] Stopped: {exc}")
        if args.block:
            print("[CLIENT] Fix the cause, then run the same command again: finished sessions are skipped.")
        return 1
    finally:
        chown_results_to_invoker(RESULTS_DIR.parent)

    if phase5:
        # Keep the agent running for the next block; Pi B keeps waiting with --auto.
        reps = " ".join(str(r) for r in sorted({r for r, _ in schedule}))
        print(f"[CLIENT] {'Block done' if todo else 'Nothing left to run'}. Next: push results from "
              f"all machines, then run  python experiments/phase5_check.py --reps {reps}")
        return 0
    _call(args.gateway, {"cmd": "finish"}, timeout=10)
    print("[CLIENT] All done. Results in results/client/ — now run: git add results && git commit && git push")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
