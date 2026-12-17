#!/usr/bin/env python3
"""
gateway_agent.py — Gateway-Pi side of the labelled live evaluation.

Run once on the gateway Pi, then start experiments/client_runner.py on Client
Pi A. Pi A tells this agent when each session starts and stops. Optional peer
Pis run experiments/extra_client.py, call status/register_peer, and never start
or stop the session.

    sudo .venv/bin/python experiments/gateway_agent.py

Per session it:
  start  clean IPS rules, restart Mosquitto, ensure NFQUEUE rules, start the
         firewall (IDS or IPS, fixed settings from plan.py) and gateway.py,
         writing logs into results/gateway/<session>/
  stop   save iptables counters, stop gateway.py and the firewall, remove
         IPS DROP rules, gzip the firewall JSONL

Phase 5 runs (plan.PHASE5_ALL_RUNS) may switch Stage 1 or Stage 2 off, turn on the
admission context and escalation, override firewall settings, and log
resources once a second (experiments/resource_monitor.py → resources.csv).

Control channel: TCP port plan.CONTROL_PORT (not inspected by the firewall).
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from dotenv import dotenv_values  # noqa: E402

from experiments import plan  # noqa: E402
from experiments.results_fs import chown_results_to_invoker, ensure_results_dir  # noqa: E402
from scripts.start_stack import (  # noqa: E402
    _clean_nfqueue_rules,
    _clear_ips_blocks,
    _ensure_nfqueue_rules,
    _wait_for_port,
)

VENV_PYTHON = REPO_ROOT / ".venv" / "bin" / "python"
PYTHON = str(VENV_PYTHON if VENV_PYTHON.exists() else Path(sys.executable))
RESULTS_DIR = REPO_ROOT / "results" / "gateway"
MOSQUITTO_CONF = Path("/etc/mosquitto/conf.d/pi_sim.conf")


def _sh(args: list[str], check: bool = False, capture: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=REPO_ROOT, text=True, capture_output=capture, check=check)


def _git_commit() -> str:
    return _sh(["git", "rev-parse", "HEAD"]).stdout.strip()


def _broker_listens_on_lan() -> bool:
    out = _sh(["ss", "-ltnH"]).stdout
    return any(
        line.split()[3] in (f"0.0.0.0:{plan.MQTT_PORT}", f"*:{plan.MQTT_PORT}", f"[::]:{plan.MQTT_PORT}")
        for line in out.splitlines() if len(line.split()) >= 4
    )


def _allow_ips(run: dict, cloud: str = "", controller_ip: str = "") -> str:
    """Build FW_ALLOW_IPS for this session.

    R4-style baseline: loopback (+ optional CLOUD_ALLOW_IP).
    Phase 4 IPS cells where Pi A is benign-only (E1/E3): also protect controller_ip
    from false-positive blocks. E5 keeps attacks=True so Pi A is not allow-listed.
    Benign Pi B (E1) is added later via FW_ALLOW_IPS_FILE in register_peer.
    """
    ips = list(plan.INFRA_ALLOW_IPS) if run["allow_list"] else []
    cloud = cloud.strip()
    if cloud and cloud not in ips:
        ips.append(cloud)
    controller_ip = controller_ip.strip()
    if (
        run.get("allow_list")
        and not run.get("attacks")
        and controller_ip
        and controller_ip not in ips
    ):
        ips.append(controller_ip)
    return ",".join(ips)


def _write_allow_ips_file(path: Path, ips: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join(dict.fromkeys(ip.strip() for ip in ips if ip and ip.strip()))
    path.write_text((body + "\n") if body else "")


def _restart_mosquitto() -> None:
    _sh(["systemctl", "restart", "mosquitto"], check=True)
    if not _wait_for_port("127.0.0.1", plan.MQTT_PORT, 20):
        raise RuntimeError("Mosquitto did not start on 127.0.0.1:1883")
    if _broker_listens_on_lan():
        return
    if MOSQUITTO_CONF.exists():
        raise RuntimeError(
            f"Mosquitto is not listening on all interfaces even with {MOSQUITTO_CONF}. "
            "Check /etc/mosquitto/mosquitto.conf."
        )
    print(f"[AGENT] Mosquitto is local-only; writing {MOSQUITTO_CONF}")
    MOSQUITTO_CONF.write_text(f"listener {plan.MQTT_PORT} 0.0.0.0\nallow_anonymous true\n")
    _sh(["systemctl", "restart", "mosquitto"], check=True)
    if not (_wait_for_port("127.0.0.1", plan.MQTT_PORT, 20) and _broker_listens_on_lan()):
        raise RuntimeError("Mosquitto still not listening on 0.0.0.0:1883 after config change")


def _stop_procs(procs: dict[str, subprocess.Popen]) -> dict[str, int]:
    """Stop the session's processes; return {name: exit code} of any that had
    already exited (a crashed stage), so the session can be failed."""
    early = {}
    for name in ("monitor", "gateway", "firewall"):
        proc = procs.get(name)
        if proc is None:
            continue
        if proc.poll() is not None:
            early[name] = proc.returncode
            continue
        os.killpg(os.getpgid(proc.pid), signal.SIGINT)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            proc.wait()
    return early


_SECRET_HINTS = ("KEY", "_SK", "_PK", "SECRET", "TRUST", "CERT", "PATH", "PASS", "TOKEN")


def _gw_settings(env: dict) -> dict:
    """GW_* settings worth recording in meta.json (no key or file paths)."""
    return {k: env[k] for k in sorted(env)
            if k.startswith("GW_") and not any(h in k for h in _SECRET_HINTS)}


def _device_ip(env: dict, prefix: str) -> str:
    for kv in env.get("GW_DEVICE_IP_MAP", "").split(","):
        pre, _, ip = kv.partition("=")
        if pre.strip() == prefix:
            return ip.strip()
    return ""


def _load_env() -> dict:
    return {**os.environ, **{k: v for k, v in dotenv_values(REPO_ROOT / ".env").items() if v is not None}}


def _cloud_reachable(env: dict) -> str:
    """'' if GET /health succeeds over TLS with the pinned cloud certificate, else the reason.

    Same TLS settings as gateway/cloud_uplink.py, so a stale certificate (the PC's
    address changed and setup_pc issued a new one) fails here, not in the run.
    """
    url = urllib.parse.urlparse(env.get("CLOUD_URL", ""))
    if not url.hostname:
        return "CLOUD_URL is not set in .env"
    port = url.port or 443
    try:
        socket.create_connection((url.hostname, port), timeout=3).close()
    except OSError as exc:
        return (f"cloud receiver {url.hostname}:{port} not reachable ({exc}): start "
                "python -m cloud.https_server on the PC and keep the PC awake")
    cert = env.get("CLOUD_TLS_CERT", "")
    if cert and not Path(cert).is_absolute():
        cert = str(REPO_ROOT / cert)
    if not cert or not Path(cert).exists():
        return f"CLOUD_TLS_CERT missing on the gateway ({cert or 'not set'}): run python -m cloud.setup_gateway"
    try:
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(cert)
        health = f"{url.scheme}://{url.netloc}/health"
        with urllib.request.urlopen(health, context=ctx, timeout=5) as resp:
            if resp.status == 200:
                return ""
            return f"cloud /health answered HTTP {resp.status}"
    except (OSError, ssl.SSLError, ValueError) as exc:
        return (f"cloud TLS check failed ({exc}). If the PC address changed, copy the new bundle "
                "from the PC and run python -m cloud.setup_gateway on the gateway")


class Agent:
    PEER_FRESH_S = 15.0

    def __init__(self) -> None:
        self.procs: dict[str, subprocess.Popen] = {}
        self.session: str | None = None
        self.session_dir: Path | None = None
        self.meta: dict = {}
        # Pis running extra_client report tag, plan and code fingerprint with every status call.
        self.peers_seen: dict[str, dict] = {}
        self.fingerprint = plan.code_fingerprint()

    def note_peer(self, req: dict, ip: str) -> None:
        tag = str(req.get("tag") or "").strip()
        if tag:
            self.peers_seen[tag] = {"ip": ip, "plan_id": req.get("plan_id"), "fp": req.get("fp"),
                                    "t": time.time()}

    def problems(self, runs: list[str], pi_a_ip: str, pi_a_fp: str | None) -> list[str]:
        """Everything that would spoil a Phase 5 session, found before it starts."""
        unknown = [r for r in runs if r not in plan.RUNS]
        if unknown:
            return [f"gateway does not know runs {unknown}: run scripts/safe_pull.sh on the gateway "
                    "and restart the agent"]
        probs: list[str] = []
        fp = self.fingerprint
        if fp != plan.code_fingerprint():
            probs.append("code changed on the gateway since the agent started: restart the agent")
        if pi_a_fp != fp:
            probs.append(f"code differs: gateway {fp}, Pi A {pi_a_fp or 'old client'} — "
                         "run scripts/safe_pull.sh on both and restart")
        cfgs = [plan.RUNS[r] for r in runs]
        needs_b = any(plan.has_pi_b(r) and plan.pi_b_traffic_mode(r)["role"] not in ("off", "idle")
                      for r in runs)
        b = self.peers_seen.get("pi2")
        b_fresh = b is not None and time.time() - b["t"] <= self.PEER_FRESH_S
        if needs_b:
            if not b_fresh:
                probs.append("Pi B is not polling the agent: on Pi B run "
                             "sudo .venv/bin/python experiments/extra_client.py --tag pi2 --auto")
            elif b.get("fp") != fp:
                probs.append(f"code differs: gateway {fp}, Pi B {b.get('fp') or 'old extra_client'} — "
                             "run scripts/safe_pull.sh on Pi B and restart extra_client")
        env = _load_env()
        if any(c.get("context") for c in cfgs):
            pi1, pi2 = _device_ip(env, "pi1"), _device_ip(env, "pi2")
            if not pi1 or not pi2:
                probs.append("context runs need GW_DEVICE_IP_MAP=pi1=<Pi A IP>,pi2=<Pi B IP> in .env")
            else:
                if pi1 != pi_a_ip:
                    probs.append(f"GW_DEVICE_IP_MAP has pi1={pi1}, but Pi A is {pi_a_ip}")
                if b_fresh and pi2 != b["ip"]:
                    probs.append(f"GW_DEVICE_IP_MAP has pi2={pi2}, but Pi B is {b['ip']}")
        if any(c.get("stage2", True) for c in cfgs):
            if env.get("GW_CLOUD_FORWARD", "0").strip().lower() not in ("1", "true", "yes", "on"):
                probs.append("GW_CLOUD_FORWARD is not 1 in the gateway .env")
            else:
                why = _cloud_reachable(env)
                if why:
                    probs.append(why)
        free_gb = shutil.disk_usage(REPO_ROOT).free / 1e9
        if free_gb < 2:
            probs.append(f"only {free_gb:.1f} GB free on the gateway")
        return probs

    def preflight(self, req: dict, peer_ip: str) -> dict:
        runs = list(req.get("runs") or [])
        probs = self.problems(runs, peer_ip, req.get("fp"))
        if self.session:
            probs.append(f"session {self.session} is still active on the agent")
        return {"ok": True, "problems": probs, "gateway_fp": self.fingerprint, "plan_id": plan.PLAN_ID,
                "peers": {k: {**v, "age_s": round(time.time() - v["t"], 1)}
                          for k, v in self.peers_seen.items()}}

    # ── start ──────────────────────────────────────────────────────────────────
    def start(self, req: dict, peer_ip: str) -> dict:
        if self.session:
            self.stop({"session": self.session})
        session = req["session"]
        if req["run"] not in plan.RUNS:
            raise RuntimeError(f"gateway does not know run {req['run']}: pull the latest code and restart")
        run = plan.RUNS[req["run"]]
        if req["run"] in plan.PHASE5_ALL_RUNS:
            probs = self.problems([req["run"]], peer_ip, req.get("fp"))
            if probs:
                raise RuntimeError("; ".join(probs))
        out = RESULTS_DIR / session
        if out.exists():
            # Keep an interrupted attempt instead of deleting it.
            aside = RESULTS_DIR / "_aborted" / f"{session}-{time.strftime('%Y%m%d-%H%M%S')}"
            aside.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(out), str(aside))
            print(f"[AGENT] moved earlier {session} to {aside}")
        ensure_results_dir(out)

        stage1 = run.get("stage1", True)
        stage2 = run.get("stage2", True)
        print(f"\n[AGENT] ===== start {session}  block={run['block']}  allow_list={run['allow_list']}  "
              f"stage1={stage1}  stage2={stage2}  context={run.get('context', False)}  "
              f"escalate={run.get('escalate', False)} =====")
        _sh(["systemctl", "stop", "mqtt_firewall"])
        _sh(["pkill", "-f", "firewall/mqtt_firewall\\.py"])
        _sh(["pkill", "-f", "gateway/gateway\\.py"])
        _sh(["pkill", "-f", "experiments/resource_monitor\\.py"])
        self.procs.clear()   # entries left by a start that failed half-way
        _clear_ips_blocks(plan.MQTT_PORT, False)
        _restart_mosquitto()
        _clean_nfqueue_rules(plan.MQTT_PORT, 0, False)
        if stage1:
            _ensure_nfqueue_rules(plan.MQTT_PORT, 0, False)

        env = _load_env()
        env.update(plan.FIXED_FW_SETTINGS)
        allow_file = out / "allow_ips_extra.txt"
        _write_allow_ips_file(allow_file, [])
        allow_csv = _allow_ips(run, env.get("CLOUD_ALLOW_IP", ""), peer_ip)
        env.update({
            "FW_QUEUE_NUM": "0",
            "FW_MODEL_PATH": str(REPO_ROOT / "firewall" / "lightgbm_model.txt"),
            "FW_SCALER_PATH": str(REPO_ROOT / "firewall" / "standard_scaler.pkl"),
            "FW_BLOCK_VERDICT": "true" if run["block"] else "false",
            "FW_ALLOW_IPS": allow_csv,
            "FW_ALLOW_IPS_FILE": str(allow_file),
            "FW_LOG_FILE": str(out / "firewall.log"),
            "FW_JSONL_FILE": str(out / "firewall.jsonl"),
            "GATEWAY_IP": "127.0.0.1",
            "GATEWAY_PORT": str(plan.MQTT_PORT),
            "GW_REENCRYPT_CSV_PATH": str(out / "reencrypt_metrics.csv"),
            "PYTHONUNBUFFERED": "1",
        })
        # Phase 5 switches. Clear them first so a value left in .env cannot leak into a run.
        env.update({"FW_CONTEXT_FILE": "", "GW_CONTEXT_FILE": "", "FW_ESCALATE_AFTER_N": "0",
                    "GW_UPLINK_STATUS_FILE": ""})
        # The context window and the protection count are read in every context run,
        # not only in escalation runs: pin them so a value in .env cannot apply.
        env.update({k: plan.ESCALATION_SETTINGS[k] for k in ("FW_ESCALATE_WINDOW_S", "FW_PROTECT_AFTER")})
        if run.get("context"):
            ctx = str(out / "context.json")
            env.update({"FW_CONTEXT_FILE": ctx, "GW_CONTEXT_FILE": ctx})
        if run.get("escalate"):
            env.update(plan.ESCALATION_SETTINGS)
        env.update(run.get("fw_overrides", {}))
        if run.get("monitor"):
            env["GW_UPLINK_STATUS_FILE"] = str(out / "uplink_status.json")
            # One upload log per Phase 5 session: every message's HTTPS result and
            # the cloud's context verdict, matched without clock offsets.
            env["GW_CLOUD_LOG"] = str(out / "cloud_uplink.jsonl")
        print(f"[AGENT] FW_ALLOW_IPS={allow_csv or '(none)'}  extra_file={allow_file.name}")

        if stage1:
            fw_out = open(out / "firewall_console.log", "w")
            self.procs["firewall"] = subprocess.Popen(
                [PYTHON, str(REPO_ROOT / "firewall" / "mqtt_firewall.py")],
                cwd=REPO_ROOT / "firewall", env=env, stdout=fw_out, stderr=subprocess.STDOUT,
                preexec_fn=os.setsid,
            )
            time.sleep(8)
            if self.procs["firewall"].poll() is not None:
                raise RuntimeError(f"firewall exited early, see {out / 'firewall_console.log'}")

        if stage2:
            gw_out = open(out / "gateway_console.log", "w")
            self.procs["gateway"] = subprocess.Popen(
                [PYTHON, str(REPO_ROOT / "gateway" / "gateway.py")],
                cwd=REPO_ROOT, env=env, stdout=gw_out, stderr=subprocess.STDOUT,
                preexec_fn=os.setsid,
            )
            time.sleep(5)
            if self.procs["gateway"].poll() is not None:
                raise RuntimeError(f"gateway.py exited early, see {out / 'gateway_console.log'}")

        if run.get("monitor"):
            mon = [PYTHON, str(REPO_ROOT / "experiments" / "resource_monitor.py"),
                   "--out", str(out / "resources.csv"),
                   "--uplink-status", env["GW_UPLINK_STATUS_FILE"]]
            mon += ["--expect", "mosquitto"]
            for name in ("firewall", "gateway"):
                if name in self.procs:
                    mon += ["--pid", f"{name}={self.procs[name].pid}", "--expect", name]
            self.procs["monitor"] = subprocess.Popen(
                mon, cwd=REPO_ROOT, env=env, stdout=open(out / "monitor_console.log", "w"),
                stderr=subprocess.STDOUT, preexec_fn=os.setsid,
            )

        self.session, self.session_dir = session, out
        self.meta = {
            "session": session,
            "run": req["run"],
            "rep": req.get("rep"),
            "run_config": run,
            "fw_settings": {k: env[k] for k in sorted(env) if k.startswith("FW_") and "PATH" not in k},
            "gw_settings": _gw_settings(env),
            "stages": {"stage1": stage1, "stage2": stage2},
            "gateway_host": socket.gethostname(),
            "gateway_lan_ip": req.get("gateway_ip", ""),
            "client_ip": peer_ip,
            "peer_clients": [],
            "git_commit": _git_commit(),
            "code_fingerprint": self.fingerprint,
            "plan_id": plan.PLAN_ID,
            "start_wall_ns": time.time_ns(),
        }
        print(f"[AGENT] {session} running (client {peer_ip})")
        return {"ok": True, "gw_time": time.time(), "session": session}

    def status(self) -> dict:
        meta = self.meta or {}
        run_id = meta.get("run")
        run_cfg = meta.get("run_config") or {}
        return {
            "ok": True,
            "gw_time": time.time(),
            "host": socket.gethostname(),
            "session": self.session,
            # Tells a rerun of the same session name apart from the interrupted attempt.
            "start_ns": meta.get("start_wall_ns"),
            "run": run_id,
            "rep": meta.get("rep"),
            "pi_b": run_cfg.get("pi_b"),
            "controller_ip": meta.get("client_ip"),
            "peer_clients": list(meta.get("peer_clients", [])),
        }

    def register_peer(self, req: dict, peer_ip: str) -> dict:
        """Record an extra client Pi. Does not start or stop the session."""
        if not self.session:
            return {"ok": False, "error": "no active session"}
        want = req.get("session")
        if want and want != self.session:
            return {"ok": False, "error": f"active session is {self.session}, not {want}"}
        tag = str(req.get("tag") or "peer").strip() or "peer"
        entry = {"tag": tag, "client_ip": peer_ip, "host": req.get("host", "")}
        peers = self.meta.setdefault("peer_clients", [])
        peers[:] = [p for p in peers if not (p.get("tag") == tag or p.get("client_ip") == peer_ip)]
        peers.append(entry)
        # Context runs map device ids to addresses statically; a wrong map mislabels messages.
        if ((self.meta or {}).get("run_config") or {}).get("context"):
            want_ip = _device_ip(self.meta.get("gw_settings", {}), tag)
            if want_ip and want_ip != peer_ip:
                print(f"[AGENT] WARNING: GW_DEVICE_IP_MAP has {tag}={want_ip}, but the peer is {peer_ip}. "
                      "Admission context for this Pi will be wrong — stop and fix .env.")
                self.meta.setdefault("warnings", []).append(f"{tag} ip {peer_ip} != map {want_ip}")
        # E1: Pi B is benign under IPS — add to dynamic allow-list so FPs do not DROP it.
        run = (self.meta or {}).get("run_config") or {}
        if run.get("allow_list") and run.get("pi_b") == "benign" and self.session_dir:
            allow_file = self.session_dir / "allow_ips_extra.txt"
            existing = []
            if allow_file.exists():
                existing = [ln.strip() for ln in allow_file.read_text().splitlines() if ln.strip()]
            if peer_ip not in existing:
                existing.append(peer_ip)
            _write_allow_ips_file(allow_file, existing)
            print(f"[AGENT] allow-listed benign peer {peer_ip} via {allow_file.name}")
        print(f"[AGENT] peer registered tag={tag} ip={peer_ip} for {self.session}")
        return {"ok": True, "session": self.session, "peer_clients": peers}

    # ── stop ───────────────────────────────────────────────────────────────────
    def stop(self, req: dict) -> dict:
        if not self.session or req.get("session") != self.session:
            return {"ok": False, "error": f"no active session {req.get('session')}"}
        out = self.session_dir
        (out / "iptables_counters.txt").write_text(_sh(["iptables", "-L", "INPUT", "-v", "-x", "-n"]).stdout)
        (out / "iptables_rules.txt").write_text(_sh(["iptables", "-S"]).stdout)
        early = _stop_procs(self.procs)
        self.procs.clear()
        _clear_ips_blocks(plan.MQTT_PORT, False)
        if early:
            print(f"[AGENT] WARNING: exited before the stop: {early}")
        self.meta["exited_early"] = early

        jsonl = out / "firewall.jsonl"
        if jsonl.exists():
            with open(jsonl, "rb") as src, gzip.open(str(jsonl) + ".gz", "wb") as dst:
                shutil.copyfileobj(src, dst)
            jsonl.unlink()

        self.meta["stop_wall_ns"] = time.time_ns()
        (out / "meta.json").write_text(json.dumps(self.meta, indent=2))
        chown_results_to_invoker(REPO_ROOT / "results")
        print(f"[AGENT] ===== stop {self.session} — saved to {out} =====")
        self.session, self.session_dir = None, None
        return {"ok": True}


def _beacon(stop: threading.Event, agent: "Agent") -> None:
    """Broadcast this agent's presence so client Pis can find it without an IP."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        while not stop.is_set():
            msg = json.dumps({
                "magic": plan.BEACON_MAGIC,
                "port": plan.CONTROL_PORT,
                "host": socket.gethostname(),
                "session": agent.session,
            }).encode()
            try:
                s.sendto(msg, ("255.255.255.255", plan.BEACON_PORT))
            except OSError:
                pass
            stop.wait(2.0)


class Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        agent: Agent = self.server.agent  # type: ignore[attr-defined]
        try:
            req = json.loads(self.rfile.readline().decode())
            cmd = req.get("cmd")
            if cmd == "ping":
                gw_ns = time.time_ns()
                resp = {"ok": True, "gw_time": gw_ns / 1e9, "gw_time_ns": gw_ns,
                        "host": socket.gethostname(), "session": agent.session}
            elif cmd == "status":
                agent.note_peer(req, self.client_address[0])
                resp = agent.status()
            elif cmd == "preflight":
                resp = agent.preflight(req, self.client_address[0])
            elif cmd == "register_peer":
                resp = agent.register_peer(req, self.client_address[0])
            elif cmd == "start":
                resp = agent.start(req, self.client_address[0])
            elif cmd == "stop":
                resp = agent.stop(req)
            elif cmd == "finish":
                resp = {"ok": True}
                self.server.finished = True  # type: ignore[attr-defined]
            else:
                resp = {"ok": False, "error": f"unknown cmd {cmd}"}
        except Exception as exc:
            print(f"[AGENT] ERROR: {exc}", file=sys.stderr)
            resp = {"ok": False, "error": str(exc)}
        self.wfile.write((json.dumps(resp) + "\n").encode())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=plan.CONTROL_PORT)
    args = parser.parse_args()
    if os.geteuid() != 0:
        print("Run as root:  sudo .venv/bin/python experiments/gateway_agent.py")
        return 1

    ensure_results_dir(RESULTS_DIR)
    try:
        from cloud.setup_gateway import ensure_gateway_cloud
        ensure_gateway_cloud(require_bundle=False)
    except Exception as exc:
        print(f"[AGENT] cloud setup skipped: {exc}", file=sys.stderr)
    agent = Agent()
    stop_beacon = threading.Event()
    threading.Thread(target=_beacon, args=(stop_beacon, agent), daemon=True).start()
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("0.0.0.0", args.port), Handler) as server:
        server.agent = agent  # type: ignore[attr-defined]
        server.finished = False  # type: ignore[attr-defined]
        server.timeout = 1.0
        print(f"[AGENT] Waiting for client Pis on port {args.port} (Ctrl+C to quit)")
        try:
            while not server.finished:  # type: ignore[attr-defined]
                server.handle_request()
        except KeyboardInterrupt:
            print("\n[AGENT] Interrupted.")
        finally:
            stop_beacon.set()
            if agent.session:
                agent.stop({"session": agent.session})
    print("[AGENT] All sessions done. Results in results/gateway/ — now run: git add results && git commit && git push")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
