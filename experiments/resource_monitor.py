#!/usr/bin/env python3
"""
resource_monitor.py — once-per-second resource log on the gateway Pi (Phase 5).

gateway_agent.py starts it for runs with "monitor": True. Run it by hand for the
idle baseline before each ablation block (agent stopped, Mosquitto running):

    sudo .venv/bin/python experiments/resource_monitor.py \
        --out results/gateway/IDLE_rep93/resources.csv --duration 300

Each row: system CPU (total and per core), load, RAM; CPU % (100 = one core),
RSS and thread count of mosquitto, the firewall, gateway.py and this monitor;
NFQUEUE counters; uplink queue depth; SoC temperature; throttling flags; CPU clock (MHz).

The monitor opens no broker connection, so Stage 1 never inspects its traffic.
Searching the process table costs this monitor several % of a core, so a missing
process named with --expect (all of them when none is given) is looked for every
SEARCH_EVERY_S, and any other only every STRAY_EVERY_S, which still catches a stray
firewall or gateway in a run with that stage off. The agent passes the PIDs it started.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import signal
import subprocess
import time
from pathlib import Path

import psutil

PROCS = ("mosquitto", "firewall", "gateway", "monitor")
NFQUEUE_PROC = Path("/proc/net/netfilter/nfnetlink_queue")
THERMAL = Path("/sys/class/thermal/thermal_zone0/temp")
# All four Pi 4 cores share one clock. The ondemand governor moves it between
# 600 and 1800 MHz, so CPU % at different loads is work at different speeds.
CPU_FREQ = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
THROTTLE_EVERY_S = 5.0
SEARCH_EVERY_S = 10.0
STRAY_EVERY_S = 60.0


def _matches(name: str, proc: psutil.Process) -> bool:
    try:
        if name == "mosquitto":
            return proc.name() == "mosquitto"
        cmd = proc.cmdline()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return False
    if name == "firewall":
        return any(a.endswith("mqtt_firewall.py") for a in cmd)
    if name == "gateway":
        return any(a.endswith("gateway/gateway.py") or a == "gateway.py" for a in cmd)
    return False


def _find(name: str) -> psutil.Process | None:
    for proc in psutil.process_iter():
        if _matches(name, proc):
            return proc
    return None


def _alive(proc: psutil.Process) -> bool:
    """A crashed child of the agent stays a zombie until the agent reaps it."""
    try:
        return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False


def _prime(proc: psutil.Process | None) -> psutil.Process | None:
    if proc is None:
        return None
    try:
        proc.cpu_percent(None)  # first call starts the interval and returns 0.0
        return proc
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


def _nfqueue(queue_num: int) -> dict:
    """Counters for one queue, or {} when no program is bound to it."""
    try:
        lines = NFQUEUE_PROC.read_text().splitlines()
    except OSError:
        return {}
    for line in lines:
        f = line.split()
        if len(f) >= 8 and f[0] == str(queue_num):
            return {"nfq_queue_total": f[2], "nfq_dropped": f[5],
                    "nfq_user_dropped": f[6], "nfq_id_seq": f[7]}
    return {}


def _uplink(path: str) -> dict:
    if not path:
        return {}
    try:
        st = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {}
    age = (time.time_ns() - int(st.get("t_ns", 0))) / 1e9
    return {"uplink_qsize": st.get("qsize", ""), "uplink_status_age_s": f"{age:.1f}"}


def _temp_c() -> str:
    try:
        return f"{int(THERMAL.read_text().strip()) / 1000:.1f}"
    except (OSError, ValueError):
        return ""


def _cpu_mhz() -> str:
    try:
        return str(int(CPU_FREQ.read_text().strip()) // 1000)
    except (OSError, ValueError):
        return ""


def _throttled() -> str:
    try:
        out = subprocess.run(["vcgencmd", "get_throttled"], capture_output=True,
                             text=True, timeout=2).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.split("=", 1)[1] if "=" in out else ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="CSV path")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--duration", type=float, default=0.0, help="seconds; 0 = until SIGINT/SIGTERM")
    ap.add_argument("--pid", action="append", default=[], metavar="NAME=PID",
                    help="known PID for firewall or gateway (otherwise found by command line)")
    ap.add_argument("--expect", action="append", default=[], choices=PROCS[:3],
                    help="process expected to run (repeat); only these are searched for. Default: all")
    ap.add_argument("--uplink-status", default="", help="JSON status file written by gateway/cloud_uplink.py")
    ap.add_argument("--queue-num", type=int, default=0)
    args = ap.parse_args()

    stop = {"flag": False}

    def _stop(*_):
        stop["flag"] = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    procs: dict[str, psutil.Process | None] = {n: None for n in PROCS}
    procs["monitor"] = _prime(psutil.Process())
    for item in args.pid:
        name, _, pid = item.partition("=")
        if name in procs and pid.isdigit():
            try:
                procs[name] = _prime(psutil.Process(int(pid)))
            except psutil.NoSuchProcess:
                pass

    expect = set(args.expect or PROCS[:3])
    next_search = {n: 0.0 for n in PROCS[:3]}
    ncores = psutil.cpu_count() or 1
    psutil.cpu_percent(percpu=True)
    fields = (["t_ns", "cpu_total_pct"] + [f"cpu{i}_pct" for i in range(ncores)]
              + ["load1", "mem_used_mb", "mem_avail_mb"]
              + [f"{n}_{m}" for n in PROCS for m in ("cpu_pct", "rss_mb", "threads")]
              + ["nfq_queue_total", "nfq_dropped", "nfq_user_dropped", "nfq_id_seq",
                 "uplink_qsize", "uplink_status_age_s", "temp_c", "throttled", "cpu_mhz"])

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    t_end = time.monotonic() + args.duration if args.duration > 0 else None
    next_tick = time.monotonic() + args.interval
    next_throttle = 0.0
    throttled = ""
    with open(out, "w", newline="", buffering=1) as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        while not stop["flag"]:
            delay = next_tick - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            if stop["flag"]:
                break
            next_tick += args.interval
            now = time.monotonic()

            per = psutil.cpu_percent(percpu=True)
            vm = psutil.virtual_memory()
            row = {"t_ns": time.time_ns(),
                   "cpu_total_pct": f"{sum(per) / len(per):.1f}",
                   "load1": f"{os.getloadavg()[0]:.2f}",
                   "mem_used_mb": f"{(vm.total - vm.available) / 2**20:.1f}",
                   "mem_avail_mb": f"{vm.available / 2**20:.1f}"}
            row.update({f"cpu{i}_pct": f"{v:.1f}" for i, v in enumerate(per)})

            for name in PROCS:
                proc = procs[name]
                if proc is not None and not _alive(proc):
                    proc = procs[name] = None
                if proc is None:
                    if name not in next_search or now < next_search[name]:
                        continue
                    next_search[name] = now + (SEARCH_EVERY_S if name in expect else STRAY_EVERY_S)
                    procs[name] = _prime(_find(name))
                    continue  # primed this tick (if found); the first reading comes next tick
                try:
                    with proc.oneshot():
                        row[f"{name}_cpu_pct"] = f"{proc.cpu_percent(None):.1f}"
                        row[f"{name}_rss_mb"] = f"{proc.memory_info().rss / 2**20:.1f}"
                        row[f"{name}_threads"] = proc.num_threads()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    procs[name] = None

            row.update(_nfqueue(args.queue_num))
            row.update(_uplink(args.uplink_status))
            row["temp_c"] = _temp_c()
            if now >= next_throttle:
                throttled = _throttled()
                next_throttle = now + THROTTLE_EVERY_S
            row["throttled"] = throttled
            row["cpu_mhz"] = _cpu_mhz()
            w.writerow(row)

            if t_end is not None and now >= t_end:
                break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
