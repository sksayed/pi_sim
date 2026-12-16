"""HTTPS cloud receiver. Listens on port 8443.

Verifies the gateway ML-DSA signature, decapsulates ML-KEM, decrypts AES-GCM,
then applies the replay rule. An HTTP 200 is returned only after all of those
succeed. A retry of the latest accepted (device_id, seq) returns 200 with
duplicate=true and is not stored again. An older seq returns 409.

    python -m cloud.https_server
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psutil
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "gateway"))

from benign_pipeline import encode_signed_envelope
from cloud.uplink_keys import decapsulate, load_pinned, read_alg, verify
from shared.admission_context import Context
from shared.clock_sync import e2e_ns, measure_offset_ns

PORT = int(os.getenv("CLOUD_PORT", "8443"))
BIND = os.getenv("CLOUD_BIND", "0.0.0.0")
LOG_PATH = Path(os.getenv("CLOUD_LOG", str(REPO_ROOT / "results" / "cloud" / "uplink.jsonl")))
REPLAY_PATH = Path(os.getenv("CLOUD_REPLAY", str(REPO_ROOT / "results" / "cloud" / "replay_state.json")))
MAX_BODY = 256 * 1024
# Start a new log file past this size (GitHub refuses files over 100 MB).
# The full file stays as it was; readers take results/cloud/uplink*.jsonl.
LOG_MAX_BYTES = int(float(os.getenv("CLOUD_LOG_MAX_MB", "40")) * 1e6)


def _fresh_log_path(base: Path) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path, n = base.with_name(f"{base.stem}_{stamp}{base.suffix}"), 1
    while path.exists():
        path, n = base.with_name(f"{base.stem}_{stamp}-{n}{base.suffix}"), n + 1
    return path


def pick_log_path(base: Path) -> Path:
    """base, or the newest rotated file below the limit, or a new rotated file."""
    if not base.exists() or base.stat().st_size < LOG_MAX_BYTES:
        return base
    rotated = sorted(base.parent.glob(f"{base.stem}_*{base.suffix}"), key=lambda p: p.stat().st_mtime)
    if rotated and rotated[-1].stat().st_size < LOG_MAX_BYTES:
        return rotated[-1]
    return _fresh_log_path(base)


def reset_replay_file(path: Path) -> None:
    """Drop leftover last-seq state so this process starts empty."""
    for candidate in (path, path.with_suffix(path.suffix + ".tmp")):
        try:
            candidate.unlink()
        except FileNotFoundError:
            continue
        print(f"[CLOUD] removed leftover {candidate}")


class ReplayStore:
    """Last accepted seq per device. The file is replaced atomically."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.last: dict[str, int] = {}
        if path.exists():
            self.last = {k: int(v) for k, v in json.loads(path.read_text()).items()}

    def decide(self, device_id: str, seq: int) -> str:
        """accept, duplicate, or replay. accept is persisted before return."""
        with self._lock:
            prev = self.last.get(device_id)
            if prev is None or seq > prev:
                self.last[device_id] = seq
                self._save()
                return "accept"
            if seq == prev:
                return "duplicate"
            return "replay"

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.last, indent=2) + "\n")
        os.replace(tmp, self.path)


class CloudState:
    def __init__(self) -> None:
        trust = Path(os.environ["CLOUD_TRUST"])
        pk_path = Path(os.environ["CLOUD_GATEWAY_PK"])
        sk_path = Path(os.environ["CLOUD_KEM_SK"])
        self.gateway_pk = load_pinned(pk_path, trust, "gateway_sig_pk")
        self.sig_alg = read_alg(pk_path, "ML-DSA-65")
        self.kem_sk = sk_path.read_bytes()
        self.kem_alg = read_alg(sk_path, "ML-KEM-768")
        self.replay = ReplayStore(REPLAY_PATH)
        self.log_lock = threading.Lock()
        self.counter_lock = threading.Lock()
        self.accepted = 0
        self.duplicates = 0
        self.rejected = 0
        self.crypto_ns_sum = 0
        self.crypto_n = 0
        self.offset_lock = threading.Lock()
        self.clock_offset_ns: int | None = None
        self.started = time.perf_counter()
        self.proc = psutil.Process()
        self.proc.cpu_percent(interval=None)
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        self.log_path = pick_log_path(LOG_PATH)

    def set_clock_offset(self, offset_ns: int) -> None:
        with self.offset_lock:
            self.clock_offset_ns = int(offset_ns)

    def get_clock_offset(self) -> int | None:
        with self.offset_lock:
            return self.clock_offset_ns

    def log(self, record: dict) -> None:
        with self.counter_lock:
            accepted = self.accepted
            duplicates = self.duplicates
            rejected = self.rejected
            crypto_n = self.crypto_n
            crypto_sum = self.crypto_ns_sum
        elapsed = max(time.perf_counter() - self.started, 1e-9)
        decisions = accepted + rejected
        record.setdefault("t_ns", time.time_ns())
        record["rss_kb"] = self.proc.memory_info().rss // 1024
        record["cpu_percent"] = self.proc.cpu_percent(interval=None)
        record["accepted_total"] = accepted
        record["duplicate_total"] = duplicates
        record["rejected_total"] = rejected
        record["elapsed_s"] = round(elapsed, 3)
        record["accept_per_s"] = round(accepted / elapsed, 6)
        record["delivery_ratio"] = round(accepted / decisions, 6) if decisions else None
        record["mean_verify_decrypt_ns"] = int(crypto_sum / crypto_n) if crypto_n else None
        line = json.dumps(record, separators=(",", ":"))
        with self.log_lock:
            with self.log_path.open("a") as fh:
                fh.write(line + "\n")
                size = fh.tell()
            if size >= LOG_MAX_BYTES:
                self.log_path = _fresh_log_path(LOG_PATH)
                print(f"[CLOUD] log reached {size / 1e6:.0f} MB; continuing in {self.log_path.name}")


STATE: CloudState | None = None


# Admission-context risk levels at or above this one are quarantined:
# accepted and stored, but flagged so downstream consumers can hold them.
QUARANTINE_AT = os.getenv("CLOUD_QUARANTINE_AT", "hostile")
_RISK_ORDER = {"clear": 0, "watch": 1, "hostile": 2, "unknown": 1}


def open_envelope_ctx(payload: dict) -> tuple[bool, str, bytes, int, Context | None]:
    """open_envelope plus the signed admission context (None for a V1 envelope)."""
    assert STATE is not None
    t0 = time.perf_counter_ns()
    ctx = None
    try:
        kem_ct = base64.b64decode(payload["kem_ciphertext"], validate=True)
        nonce = base64.b64decode(payload["nonce"], validate=True)
        ciphertext = base64.b64decode(payload["ciphertext"], validate=True)
        signature = base64.b64decode(payload["signature"], validate=True)
        admission = (base64.b64decode(payload["admission"], validate=True)
                     if "admission" in payload else None)
        message = encode_signed_envelope(
            payload["device_id"], int(payload["seq"]), kem_ct, nonce, ciphertext, admission
        )
    except (KeyError, TypeError, ValueError) as exc:
        return False, f"malformed:{exc}", b"", time.perf_counter_ns() - t0, None
    if not verify(STATE.sig_alg, STATE.gateway_pk, message, signature):
        return False, "bad_signature", b"", time.perf_counter_ns() - t0, None
    if admission is not None:
        try:
            ctx = Context.decode(admission)
        except ValueError:
            return False, "bad_admission", b"", time.perf_counter_ns() - t0, None
    try:
        ss = decapsulate(STATE.kem_alg, STATE.kem_sk, kem_ct)
        plain = AESGCM(ss[:32]).decrypt(nonce, ciphertext, None)
    except Exception:
        return False, "decrypt_failed", b"", time.perf_counter_ns() - t0, None
    return True, "ok", plain, time.perf_counter_ns() - t0, ctx


def open_envelope(payload: dict) -> tuple[bool, str, bytes, int]:
    """Return ok, reason, plaintext, verify/decrypt nanoseconds."""
    ok, reason, plain, ns, _ = open_envelope_ctx(payload)
    return ok, reason, plain, ns


def quarantined(ctx: Context | None) -> bool:
    return ctx is not None and _RISK_ORDER.get(ctx.risk, 0) >= _RISK_ORDER.get(QUARANTINE_AT, 2)


def _as_int(value: object) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def hop_fields(payload: dict, plain: bytes) -> dict:
    """Join fields for one envelope. Client stamps come from the plaintext."""
    inner: dict = {}
    if plain:
        try:
            parsed = json.loads(plain)
            if isinstance(parsed, dict):
                inner = parsed
        except (json.JSONDecodeError, UnicodeError, TypeError):
            inner = {}

    def pick(key: str) -> object:
        if key in inner and inner[key] not in (None, ""):
            return inner[key]
        return payload.get(key)

    t_publish = _as_int(pick("t_publish_ns"))
    client_off = _as_int(pick("client_clock_offset_ns"))
    t_cloud = time.time_ns()
    cloud_off = STATE.get_clock_offset() if STATE is not None else None
    fields: dict = {
        "msg_id": str(pick("msg_id") or ""),
        "t_publish_ns": t_publish,
        "t_gateway_recv_ns": _as_int(payload.get("t_gateway_recv_ns")),
        "t_cloud_ns": t_cloud,
        "client_clock_offset_ns": client_off,
        "cloud_clock_offset_ns": cloud_off,
    }
    if t_publish is not None and client_off is not None and cloud_off is not None:
        fields["t_e2e_ns"] = e2e_ns(t_publish, client_off, t_cloud, cloud_off)
    return {k: v for k, v in fields.items() if v is not None}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send(self, status: int, body: dict) -> None:
        raw = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path != "/health":
            self._send(404, {"ok": False, "reason": "not_found"})
            return
        self._send(200, {"ok": True})

    def do_POST(self) -> None:
        assert STATE is not None
        if self.path != "/v1/envelope":
            self._send(404, {"ok": False, "reason": "not_found"})
            return
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = 0
        if n <= 0 or n > MAX_BODY:
            STATE.rejected += 1
            STATE.log({"event": "reject", "reason": "bad_length"})
            self._send(400, {"ok": False, "reason": "bad_length"})
            return
        try:
            payload = json.loads(self.rfile.read(n))
            device_id = str(payload["device_id"])
            seq = int(payload["seq"])
        except (json.JSONDecodeError, KeyError, TypeError, ValueError, UnicodeError):
            STATE.rejected += 1
            STATE.log({"event": "reject", "reason": "malformed"})
            self._send(400, {"ok": False, "reason": "malformed"})
            return

        ok, reason, plain, crypto_ns, ctx = open_envelope_ctx(payload)
        hops = hop_fields(payload, plain if ok else b"")
        if ctx is not None:
            hops["admission_risk"] = ctx.risk
            hops["quarantined"] = quarantined(ctx)
        if not ok:
            with STATE.counter_lock:
                STATE.rejected += 1
                STATE.crypto_ns_sum += crypto_ns
                STATE.crypto_n += 1
            STATE.log({
                "event": "reject", "device_id": device_id, "seq": seq,
                "reason": reason, "t_verify_decrypt_ns": crypto_ns, **hops,
            })
            status = 401 if reason == "bad_signature" else 400
            self._send(status, {
                "ok": False, "reason": reason, "device_id": device_id, "seq": seq, **hops,
            })
            return

        decision = STATE.replay.decide(device_id, seq)
        if decision == "replay":
            with STATE.counter_lock:
                STATE.rejected += 1
                STATE.crypto_ns_sum += crypto_ns
                STATE.crypto_n += 1
            STATE.log({
                "event": "replay", "device_id": device_id, "seq": seq,
                "t_verify_decrypt_ns": crypto_ns, **hops,
            })
            self._send(409, {
                "ok": False, "reason": "replay", "device_id": device_id, "seq": seq,
                "t_verify_decrypt_ns": crypto_ns, **hops,
            })
            return
        if decision == "duplicate":
            with STATE.counter_lock:
                STATE.duplicates += 1
            STATE.log({
                "event": "duplicate", "device_id": device_id, "seq": seq,
                "t_verify_decrypt_ns": crypto_ns, **hops,
            })
            self._send(200, {
                "ok": True, "duplicate": True, "device_id": device_id, "seq": seq,
                "t_verify_decrypt_ns": crypto_ns, **hops,
            })
            return

        with STATE.counter_lock:
            STATE.accepted += 1
            STATE.crypto_ns_sum += crypto_ns
            STATE.crypto_n += 1
        STATE.log({
            "event": "accept", "device_id": device_id, "seq": seq,
            "payload_bytes": len(plain), "t_verify_decrypt_ns": crypto_ns, **hops,
        })
        self._send(200, {
            "ok": True, "duplicate": False, "device_id": device_id, "seq": seq,
            "t_verify_decrypt_ns": crypto_ns, **hops,
        })


def _resource_loop(stop: threading.Event) -> None:
    assert STATE is not None
    while not stop.wait(5.0):
        STATE.log({"event": "resource"})


def _gateway_endpoint() -> tuple[str, int]:
    """Gateway agent address on the LAN. Loopback GATEWAY_IP is ignored.

    .env on this PC sets GATEWAY_IP=127.0.0.1 for a local broker. That is not
    the gateway Pi. GATEWAY_CONTROL_HOST wins; otherwise a non-loopback
    GATEWAY_IP; otherwise the UDP beacon.
    """
    port = int(os.getenv("GATEWAY_CONTROL_PORT", "9100"))
    for key in ("GATEWAY_CONTROL_HOST", "GATEWAY_IP"):
        host = os.getenv(key, "").strip()
        if host and host not in ("127.0.0.1", "localhost", "::1"):
            return host, port
    from experiments.client_runner import find_gateway
    found = find_gateway()
    if not found:
        raise RuntimeError("gateway agent not found")
    return found, port


def _clock_loop(stop: threading.Event) -> None:
    """Sample gateway-minus-cloud offset and keep it on the receiver."""
    assert STATE is not None
    while not stop.is_set():
        try:
            host, port = _gateway_endpoint()
            break
        except (OSError, RuntimeError) as exc:
            print(f"[CLOUD] clock sync has no gateway yet: {exc}", file=sys.stderr)
            if stop.wait(10.0):
                return
    else:
        return
    while not stop.is_set():
        try:
            offset_ns, rtt_ns = measure_offset_ns(host, port)
        except (OSError, RuntimeError, TimeoutError) as exc:
            STATE.log({"event": "clock_sync", "ok": False, "gateway": host, "error": str(exc)})
            print(f"[CLOUD] clock sync failed: {exc}", file=sys.stderr)
        else:
            STATE.set_clock_offset(offset_ns)
            STATE.log({
                "event": "clock_sync",
                "ok": True,
                "gateway": host,
                "clock_offset_ns": offset_ns,
                "rtt_ns": rtt_ns,
            })
            print(f"[CLOUD] clock offset {offset_ns} ns (gateway minus this PC), ping {rtt_ns} ns")
        if stop.wait(30.0):
            return


def make_server() -> ThreadingHTTPServer:
    global STATE
    from cloud.uplink_keys import kem_algorithm
    kem_algorithm()
    STATE = CloudState()
    cert = os.environ["CLOUD_TLS_CERT"]
    key = os.environ["CLOUD_TLS_KEY"]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    server = ThreadingHTTPServer((BIND, PORT), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server


def main() -> int:
    # Auto-detect Wi-Fi IP changes, refresh TLS/.env.cloud/portproxy/bundle, then serve.
    try:
        from cloud.setup_pc import prepare_cloud_pc
        prepare_cloud_pc()
    except Exception as exc:
        print(f"[CLOUD] setup_pc skipped/failed: {exc}", file=sys.stderr)

    try:
        from dotenv import load_dotenv
        load_dotenv(dotenv_path=REPO_ROOT / ".env")
        # Optional overlay when .env is not writable (e.g. owned by root).
        load_dotenv(dotenv_path=REPO_ROOT / ".env.cloud", override=True)
    except ImportError:
        pass

    # Re-read bind/port after .env.cloud may have changed.
    global BIND, PORT, LOG_PATH, REPLAY_PATH
    BIND = os.getenv("CLOUD_BIND", BIND)
    PORT = int(os.getenv("CLOUD_PORT", str(PORT)))
    LOG_PATH = Path(os.getenv("CLOUD_LOG", str(LOG_PATH)))
    REPLAY_PATH = Path(os.getenv("CLOUD_REPLAY", str(REPLAY_PATH)))

    missing = [k for k in ("CLOUD_TRUST", "CLOUD_GATEWAY_PK", "CLOUD_KEM_SK", "CLOUD_TLS_CERT", "CLOUD_TLS_KEY")
               if not os.getenv(k)]
    if missing:
        print("Missing environment variables: " + ", ".join(missing), file=sys.stderr)
        print("Run: python -m cloud.setup_pc", file=sys.stderr)
        return 1
    reset_replay_file(REPLAY_PATH)
    server = make_server()
    stop = threading.Event()
    threading.Thread(target=_resource_loop, args=(stop,), daemon=True).start()
    threading.Thread(target=_clock_loop, args=(stop,), daemon=True).start()
    print(f"[CLOUD] HTTPS on {BIND}:{PORT}  log={STATE.log_path if STATE else LOG_PATH}  replay={REPLAY_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[CLOUD] Stopped.")
    finally:
        stop.set()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
