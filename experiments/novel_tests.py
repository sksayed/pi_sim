"""Local tests for the additions that need no live run (deployed code, fresh keys).

A  Admission-context envelope (GW envelope V2): tamper, strip, inject, and
   backward-compatibility checks through the receiver's open_envelope_ctx(),
   quarantine decision, and the byte/time overhead against V1.
B  Cryptographic exhaustion of the device hop: what one message costs the
   gateway when it is valid, forged, malformed, or a replay, with the gateway
   replay guard off and on (benign_pipeline._open_device_hop).
C  Batching: envelope bytes and Stage 2 crypto time per reading when b
   readings of the live median size share one envelope.

Timings are on this machine (not the Pi); ratios are the result.
Usage:  python experiments/novel_tests.py [N]
Writes: results/analysis/novel_tests.json
"""
from __future__ import annotations

import base64
import json
import os
import statistics
import sys
import tempfile
import time
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "gateway")]

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

import benign_pipeline as bp  # noqa: E402
import cloud.https_server as rx  # noqa: E402
import device_hop.keys as dkeys  # noqa: E402
from cloud.uplink_keys import encapsulate, generate_kem, generate_sig, sign  # noqa: E402
from device_hop.envelope import seal  # noqa: E402
from shared.admission_context import Context  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100
PAYLOAD_B = 288          # live benign payload median (cost_efficiency.json)


def b64(x: bytes) -> str:
    return base64.b64encode(x).decode()


def flip_b64(s: str, pos: int) -> str:
    raw = bytearray(base64.b64decode(s))
    raw[pos % len(raw)] ^= 0x01
    return b64(bytes(raw))


def med(xs):
    return statistics.median(xs) if xs else None


def reading(i: int) -> bytes:
    base = {"device_id": "pi1-steady", "seq": i, "temp": 21.4, "hum": 40.2, "msg_id": os.urandom(16).hex(),
            "t_publish_ns": time.time_ns()}
    raw = json.dumps(base, separators=(",", ":"))
    return (raw[:-1] + ',"pad":"' + "x" * max(0, PAYLOAD_B - len(raw) - 9) + '"}').encode()


cloud_pk, cloud_sk, KEM = generate_kem()
gw_pk, gw_sk, SIG = generate_sig()


def uplink(device_id, seq, plaintext, admission=None) -> tuple[dict, int]:
    t0 = time.perf_counter_ns()
    kem_ct, ss = encapsulate(KEM, cloud_pk)
    nonce = os.urandom(12)
    ct = AESGCM(ss[:32]).encrypt(nonce, plaintext, None)
    sig = sign(SIG, gw_sk, bp.encode_signed_envelope(device_id, seq, kem_ct, nonce, ct, admission))
    ns = time.perf_counter_ns() - t0
    env = {"device_id": device_id, "seq": seq, "kem_ciphertext": b64(kem_ct), "nonce": b64(nonce),
           "ciphertext": b64(ct), "signature": b64(sig)}
    if admission is not None:
        env["admission"] = b64(admission)
    return env, ns


def body_bytes(env: dict) -> int:
    return len(json.dumps(env, separators=(",", ":")).encode())


def receiver() -> None:
    tmp = Path(tempfile.mkdtemp())
    rx.STATE = types.SimpleNamespace(sig_alg=SIG, gateway_pk=gw_pk, kem_sk=cloud_sk, kem_alg=KEM,
                                     replay=rx.ReplayStore(tmp / "replay.json"))


# ── A. admission-context envelope ────────────────────────────────────────────
def test_context() -> dict:
    receiver()
    hostile = Context(60, 41, 37, 12, 0, False, "hostile", int(time.time() * 1000)).encode()
    clear = Context(60, 12, 0, 0, 4, False, "clear", int(time.time() * 1000)).encode()
    cases = {k: 0 for k in ("v2_valid_accept", "v2_context_roundtrip", "v2_quarantine_hostile",
                            "v2_clear_not_quarantined", "v1_still_accepted",
                            "tamper_risk_byte_rejected", "tamper_block_count_rejected",
                            "strip_context_rejected", "inject_context_into_v1_rejected",
                            "swap_context_between_envelopes_rejected")}
    t_v1, t_v2, rx_v1, rx_v2, b_v1, b_v2 = [], [], [], [], [], []
    for i in range(N):
        p = reading(i)
        e2, ns2 = uplink("pi1-steady", 2 * i + 1, p, hostile)
        e1, ns1 = uplink("pi1-steady", 2 * i + 2, p)
        t_v1.append(ns1 / 1e6)
        t_v2.append(ns2 / 1e6)
        b_v1.append(body_bytes(e1))
        b_v2.append(body_bytes(e2))
        ok, _, _, ns, ctx = rx.open_envelope_ctx(e2)
        rx_v2.append(ns / 1e6)
        cases["v2_valid_accept"] += ok
        cases["v2_context_roundtrip"] += ctx is not None and ctx.encode() == hostile
        cases["v2_quarantine_hostile"] += rx.quarantined(ctx)
        ok, _, _, ns, ctx = rx.open_envelope_ctx(e1)
        rx_v1.append(ns / 1e6)
        cases["v1_still_accepted"] += ok and ctx is None
        ec, _ = uplink("pi1-steady", 10**6 + i, p, clear)
        cases["v2_clear_not_quarantined"] += not rx.quarantined(rx.open_envelope_ctx(ec)[4])
        # tamper: rewrite risk hostile -> clear (byte 18) and blocks (bytes 11..14)
        raw = bytearray(hostile)
        raw[18] = 0
        cases["tamper_risk_byte_rejected"] += not rx.open_envelope_ctx({**e2, "admission": b64(bytes(raw))})[0]
        raw = bytearray(hostile)
        raw[14] = 0
        cases["tamper_block_count_rejected"] += not rx.open_envelope_ctx({**e2, "admission": b64(bytes(raw))})[0]
        stripped = {k: v for k, v in e2.items() if k != "admission"}
        cases["strip_context_rejected"] += not rx.open_envelope_ctx(stripped)[0]
        cases["inject_context_into_v1_rejected"] += not rx.open_envelope_ctx({**e1, "admission": b64(clear)})[0]
        cases["swap_context_between_envelopes_rejected"] += not rx.open_envelope_ctx(
            {**e2, "admission": ec["admission"]})[0]
    return {"N": N, "cases": cases,
            "bytes_v1_median": med(b_v1), "bytes_v2_median": med(b_v2),
            "bytes_added": med(b_v2) - med(b_v1), "context_raw_bytes": len(hostile),
            "seal_ms_v1": med(t_v1), "seal_ms_v2": med(t_v2),
            "open_ms_v1": med(rx_v1), "open_ms_v2": med(rx_v2)}


# ── B. device-hop exhaustion and the gateway replay guard ────────────────────
def test_exhaustion() -> dict:
    gw_kem_pk, gw_kem_sk, _ = generate_kem()
    dev_pk, dev_sk, _ = generate_sig()
    dkeys.gateway_secret_key = lambda: (gw_kem_sk, KEM)
    dkeys.device_public_key = lambda _id: (dev_pk, SIG)
    msgs = [seal("pi1-steady", 10 + i, reading(i), gw_kem_pk, dev_sk, KEM, SIG)[0] for i in range(N)]

    def run(body, guard: bool) -> tuple[bool, float]:
        bp.DEVICE_REPLAY_GUARD = guard
        t0 = time.perf_counter_ns()
        try:
            bp._open_device_hop(dict(body))
            ok = True
        except (ValueError, RuntimeError, json.JSONDecodeError):
            ok = False
        return ok, (time.perf_counter_ns() - t0) / 1e6

    out = {}
    for guard in (False, True):
        bp._dev_last_seq.clear()
        r = {"valid": [], "forged_signature": [], "malformed": [], "replay": [], "stale_seq_forged": []}
        acc = {k: 0 for k in r}
        for m in msgs:                                   # first pass: valid, in order
            ok, ms = run(m, guard)
            acc["valid"] += ok
            r["valid"].append(ms)
        for i, m in enumerate(msgs):
            ok, ms = run({**m, "seq": 10**9 + i, "signature": flip_b64(m["signature"], 11)}, guard)
            acc["forged_signature"] += ok
            r["forged_signature"].append(ms)
            ok, ms = run({**m, "seq": 2 * 10**9 + i, "kem_ciphertext": "!!not-base64!!"}, guard)
            acc["malformed"] += ok
            r["malformed"].append(ms)
            ok, ms = run(m, guard)                       # exact resend of an opened message
            acc["replay"] += ok
            r["replay"].append(ms)
            ok, ms = run({**m, "signature": flip_b64(m["signature"], 5)}, guard)
            acc["stale_seq_forged"] += ok
            r["stale_seq_forged"].append(ms)
        out["guard_on" if guard else "guard_off"] = {
            k: {"opened": acc[k], "of": len(v), "median_ms": med(v),
                "msgs_per_s_one_core": 1000 / med(v) if med(v) else None} for k, v in r.items()}
    bp.DEVICE_REPLAY_GUARD = True
    return out


# ── C. batching several readings per envelope ────────────────────────────────
def test_batching() -> dict:
    rows = []
    for b in (1, 2, 4, 8, 16, 32):
        sizes, times = [], []
        for i in range(max(20, N // 2)):
            batch = [json.loads(reading(i * b + j)) for j in range(b)]
            plain = json.dumps(batch, separators=(",", ":")).encode()
            env, ns = uplink("pi1-steady", i, plain)
            sizes.append(body_bytes(env))
            times.append(ns / 1e6)
        rows.append({"batch": b, "plaintext_B": len(plain), "envelope_B": med(sizes),
                     "bytes_per_reading": med(sizes) / b, "expansion": med(sizes) / (b * PAYLOAD_B),
                     "crypto_ms_per_envelope": med(times), "crypto_ms_per_reading": med(times) / b,
                     "added_wait_s_at_2s_interval": (b - 1) * 2.0})
    return {"payload_B": PAYLOAD_B, "rows": rows}


def main() -> None:
    out = {"N": N, "platform": "PC (not the Pi)", "kem": KEM, "sig": SIG}
    out["context_envelope"] = test_context()
    print(json.dumps(out["context_envelope"], indent=1))
    out["exhaustion"] = test_exhaustion()
    print(json.dumps(out["exhaustion"], indent=1))
    out["batching"] = test_batching()
    for r in out["batching"]["rows"]:
        print(r)
    (ROOT / "results/analysis/novel_tests.json").write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
