"""Negative tests for design goals G2-G4, using the deployed verify/open code.

Fresh keys are generated with liboqs (the same calls as cloud/uplink_keys.py).
Envelopes are built with the gateway's own encoder and checked with the
receiver's own open_envelope() and ReplayStore, and with device_hop.envelope's
open_message(). Nothing is sent over the network; this tests the construction
and its implementation, not the LAN link.

Each tampering case is repeated N times on fresh envelopes.

Usage:  python experiments/security_tests.py [N]
Writes: results/analysis/security_tests.json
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

import cloud.https_server as rx  # noqa: E402
from benign_pipeline import encode_signed_envelope  # noqa: E402
from cloud.uplink_keys import encapsulate, generate_kem, generate_sig, sign  # noqa: E402
from device_hop.envelope import encode as dev_encode, open_message, seal  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100


def b64(x: bytes) -> str:
    return base64.b64encode(x).decode()


def flip(s: str, pos: int = 7) -> str:
    raw = bytearray(base64.b64decode(s))
    raw[pos % len(raw)] ^= 0x01
    return b64(bytes(raw))


# ── Gateway-to-cloud envelopes (G2, G3) ──────────────────────────────────────
cloud_pk, cloud_sk, KEM = generate_kem()
gw_pk, gw_sk, SIG = generate_sig()
rogue_pk, rogue_sk, _ = generate_sig()
other_cloud_pk, _, _ = generate_kem()


def uplink(device_id: str, seq: int, plaintext: bytes, *, kem_pk=cloud_pk, sk=gw_sk, domain_encode=None) -> dict:
    kem_ct, ss = encapsulate(KEM, kem_pk)
    nonce = os.urandom(12)
    ct = AESGCM(ss[:32]).encrypt(nonce, plaintext, None)
    enc = domain_encode or encode_signed_envelope
    sig = sign(SIG, sk, enc(device_id, seq, kem_ct, nonce, ct))
    return {"device_id": device_id, "seq": seq, "kem_ciphertext": b64(kem_ct), "nonce": b64(nonce),
            "ciphertext": b64(ct), "signature": b64(sig)}


def fresh_receiver(tmp: Path) -> None:
    rx.STATE = types.SimpleNamespace(sig_alg=SIG, gateway_pk=gw_pk, kem_sk=cloud_sk, kem_alg=KEM,
                                     replay=rx.ReplayStore(tmp / f"replay_{time.time_ns()}.json"))


def receive(env: dict) -> str:
    """Receiver decision without HTTP: same order as Handler.do_POST."""
    ok, reason, _plain, ns = rx.open_envelope(env)
    receive.ns.append(ns)
    if not ok:
        return reason.split(":")[0]
    return rx.STATE.replay.decide(str(env["device_id"]), int(env["seq"]))


receive.ns = []


def uplink_cases(tmp: Path) -> dict:
    pt = json.dumps({"device_id": "pi1-steady", "seq": 1, "temp": 21.5}).encode()
    cases = {
        "valid envelope": (lambda i: uplink("d", i, pt), "accept"),
        "AES ciphertext bit flip": (lambda i: {**(e := uplink("d", i, pt)), "ciphertext": flip(e["ciphertext"])}, "bad_signature"),
        "KEM ciphertext bit flip": (lambda i: {**(e := uplink("d", i, pt)), "kem_ciphertext": flip(e["kem_ciphertext"])}, "bad_signature"),
        "nonce bit flip": (lambda i: {**(e := uplink("d", i, pt)), "nonce": flip(e["nonce"])}, "bad_signature"),
        "sequence number changed": (lambda i: {**uplink("d", i, pt), "seq": i + 10**6}, "bad_signature"),
        "device id changed": (lambda i: {**uplink("d", i, pt), "device_id": "other"}, "bad_signature"),
        "signature bit flip": (lambda i: {**(e := uplink("d", i, pt)), "signature": flip(e["signature"], 100)}, "bad_signature"),
        "signed by unpinned key": (lambda i: uplink("d", i, pt, sk=rogue_sk), "bad_signature"),
        "fields spliced from two envelopes": (
            lambda i: {**uplink("d", i, pt), "ciphertext": uplink("d", i, b"x" * len(pt))["ciphertext"]}, "bad_signature"),
        "device-hop signature on uplink": (lambda i: uplink("d", i, pt, domain_encode=dev_encode), "bad_signature"),
        "encapsulated to wrong cloud key": (lambda i: uplink("d", i, pt, kem_pk=other_cloud_pk), "decrypt_failed"),
        "truncated base64 field": (lambda i: {**uplink("d", i, pt), "nonce": "@@@"}, "malformed"),
    }
    out = {}
    for name, (make, expect) in cases.items():
        fresh_receiver(tmp)
        receive.ns = []
        got = [receive(make(i + 1)) for i in range(N)]
        out[name] = {"n": N, "expected": expect, "matched": sum(g == expect for g in got),
                     "outcomes": {g: got.count(g) for g in set(got)},
                     "median_ms": statistics.median(receive.ns) / 1e6}
    # replay: accept seq 1..N, then resend each (duplicate of latest / older = replay)
    fresh_receiver(tmp)
    envs = [uplink("d", i, pt) for i in range(1, N + 1)]
    first = [receive(e) for e in envs]
    again = [receive(e) for e in envs]
    out["exact resend of accepted envelopes"] = {
        "n": N, "first_pass": {g: first.count(g) for g in set(first)},
        "second_pass": {g: again.count(g) for g in set(again)},
        "expected": "N-1 replay (409) + 1 duplicate (200, not stored)",
        "matched": again.count("replay") + again.count("duplicate"),
        "accepted_twice": again.count("accept")}
    return out


# ── Device-to-gateway envelopes (G4) ─────────────────────────────────────────
gw_hop_pk, gw_hop_sk, _ = generate_kem()
devA_pk, devA_sk, _ = generate_sig()
devB_pk, devB_sk, _ = generate_sig()
wrong_gw_pk, _, _ = generate_kem()


def dev_open(body: dict, device_pk=devA_pk) -> str:
    try:
        t = time.perf_counter_ns()
        open_message(body, gw_hop_sk, device_pk, KEM, SIG)
        dev_open.ns.append(time.perf_counter_ns() - t)
        return "open"
    except ValueError as e:
        dev_open.ns.append(time.perf_counter_ns() - t)
        msg = str(e)
        return "bad_signature" if "signature" in msg else ("decrypt_failed" if "decrypt" in msg else "malformed")


dev_open.ns = []


def device_cases() -> dict:
    pt = json.dumps({"device_id": "pi1-steady", "seq": 1, "temp": 21.5}).encode()
    s = lambda i, **kw: seal("pi1-steady", i, pt, kw.get("gw", gw_hop_pk), kw.get("sk", devA_sk), KEM, SIG)[0]

    def wrong_domain(i):
        b = s(i)
        msg = encode_signed_envelope("pi1-steady", i, *(base64.b64decode(b[k]) for k in ("kem_ciphertext", "nonce", "ciphertext")))
        return {**b, "signature": b64(sign(SIG, devA_sk, msg))}

    cases = {
        "valid envelope": (lambda i: s(i), "open", devA_pk),
        "AES ciphertext bit flip": (lambda i: {**(b := s(i)), "ciphertext": flip(b["ciphertext"])}, "bad_signature", devA_pk),
        "KEM ciphertext bit flip": (lambda i: {**(b := s(i)), "kem_ciphertext": flip(b["kem_ciphertext"])}, "bad_signature", devA_pk),
        "sequence number changed": (lambda i: {**s(i), "seq": i + 10**6}, "bad_signature", devA_pk),
        "device id changed": (lambda i: {**s(i), "device_id": "pi2-steady"}, "bad_signature", devA_pk),
        "device B key claims device A": (lambda i: s(i, sk=devB_sk), "bad_signature", devA_pk),
        "sealed to wrong gateway key": (lambda i: s(i, gw=wrong_gw_pk), "decrypt_failed", devA_pk),
        "uplink-domain signature on device hop": (wrong_domain, "bad_signature", devA_pk),
    }
    out = {}
    for name, (make, expect, pk) in cases.items():
        dev_open.ns = []
        got = [dev_open(make(i + 1), pk) for i in range(N)]
        out[name] = {"n": N, "expected": expect, "matched": sum(g == expect for g in got),
                     "outcomes": {g: got.count(g) for g in set(got)},
                     "median_ms": statistics.median(dev_open.ns) / 1e6}
    # Per-message key independence: N envelopes, all KEM ciphertexts and nonces distinct
    bodies = [s(i) for i in range(N)]
    out["fresh KEM ciphertext per message"] = {
        "n": N, "distinct_kem_ct": len({b["kem_ciphertext"] for b in bodies}),
        "distinct_nonce": len({b["nonce"] for b in bodies})}
    return out


def plaintext_leak(tmp: Path) -> dict:
    """G2 observable: the uplink body never contains the sensor plaintext."""
    marker = b"SENSOR-MARKER-7f3a"
    hits = 0
    for i in range(N):
        body = json.dumps(uplink("d", i + 1, b'{"note":"' + marker + b'"}')).encode()
        hits += marker in body or base64.b64encode(marker)[:12] in body
    return {"n": N, "envelopes_containing_plaintext": hits}


def main() -> None:
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        res = {"kem": KEM, "sig": SIG, "n_per_case": N,
               "uplink_G2_G3": uplink_cases(tmp), "device_hop_G4": device_cases(),
               "uplink_plaintext_G2": plaintext_leak(tmp)}
    (ROOT / "results" / "analysis" / "security_tests.json").write_text(json.dumps(res, indent=1))
    for part in ("uplink_G2_G3", "device_hop_G4"):
        print(f"== {part}")
        for k, v in res[part].items():
            print(f"  {k:40s} {v}")
    print(res["uplink_plaintext_G2"])


if __name__ == "__main__":
    main()
