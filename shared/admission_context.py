"""Admission context: what Stage 1 knows about a source address, carried into Stage 2.

Two uses of the same state:

1. Admission context in the envelope. The broker does not tell a subscriber
   which TCP connection published a message, so the binding is per source
   address: in the last `window_s` seconds, how many verdicts that address
   received, how many were attacks, how many of its connections were blocked,
   and whether it currently holds an established benign session. The context
   is a fixed 27-byte record, signed with the envelope (GW envelope V2), so the
   cloud can quarantine data that arrived from an address that was attacking.

2. Two-level enforcement. After `escalate_after` blocked connections from one
   address inside `window_s`, new connections from that address are dropped at
   their first packet. Established sessions are never cut. With `protect=True`,
   escalation is withheld while the address holds a protected session (a
   connection with at least `protect_after` consecutive benign verdicts), so a
   host shared by benign publishers keeps per-connection blocking only.

The class is pure Python and clock-agnostic (callers pass timestamps), so the
offline replay over logged sessions and the live firewall run the same code.
"""
from __future__ import annotations

import struct
import threading
from collections import defaultdict, deque
from dataclasses import dataclass

CTX_VERSION = 1
_FMT = ">BHIIIHBBQ"            # version, window, verdicts, attacks, blocks, protected, allow, risk, ts_ms
CTX_LEN = struct.calcsize(_FMT)   # 27 bytes
RISK = {0: "clear", 1: "watch", 2: "hostile", 3: "unknown"}
RISK_CODE = {v: k for k, v in RISK.items()}


@dataclass(frozen=True)
class Context:
    window_s: int
    verdicts: int
    attack_verdicts: int
    blocks: int
    protected_sessions: int
    allowlisted: bool
    risk: str
    ts_ms: int

    def encode(self) -> bytes:
        return struct.pack(_FMT, CTX_VERSION, min(self.window_s, 65535), min(self.verdicts, 2**32 - 1),
                           min(self.attack_verdicts, 2**32 - 1), min(self.blocks, 2**32 - 1),
                           min(self.protected_sessions, 65535), int(self.allowlisted),
                           RISK_CODE[self.risk], self.ts_ms)

    @classmethod
    def decode(cls, raw: bytes) -> "Context":
        if len(raw) != CTX_LEN:
            raise ValueError(f"admission context must be {CTX_LEN} bytes")
        ver, win, n, a, b, p, allow, risk, ts = struct.unpack(_FMT, raw)
        if ver != CTX_VERSION or risk not in RISK:
            raise ValueError("unknown admission context version or risk code")
        return cls(win, n, a, b, p, bool(allow), RISK[risk], ts)

    def as_dict(self) -> dict:
        return {"window_s": self.window_s, "verdicts": self.verdicts, "attack_verdicts": self.attack_verdicts,
                "blocks": self.blocks, "protected_sessions": self.protected_sessions,
                "allowlisted": self.allowlisted, "risk": self.risk, "ts_ms": self.ts_ms}

    @classmethod
    def from_dict(cls, d: dict) -> "Context":
        return cls(int(d["window_s"]), int(d["verdicts"]), int(d["attack_verdicts"]), int(d["blocks"]),
                   int(d["protected_sessions"]), bool(d["allowlisted"]), str(d["risk"]), int(d["ts_ms"]))


def unknown_context(ts_ms: int, window_s: int = 60) -> Context:
    return Context(window_s, 0, 0, 0, 0, False, "unknown", ts_ms)


class AddressState:
    """Sliding-window verdict and block history per source address."""

    def __init__(self, window_s: float = 60.0, escalate_after: int = 0, protect: bool = True,
                 protect_after: int = 3):
        self.window_s = float(window_s)
        self.escalate_after = int(escalate_after)     # 0 disables escalation
        self.protect = protect
        self.protect_after = int(protect_after)
        self._ev: dict[str, deque] = defaultdict(deque)          # ip -> (ts, kind) kind in v/a/b
        self._benign_run: dict[tuple, int] = {}                  # (ip, port, proto) -> consecutive benign
        self._closed: set[tuple] = set()
        self._escalated_at: dict[str, float] = {}
        self._established: set[tuple] = set()                    # conns seen before escalation
        self._lock = threading.Lock()

    # ── updates ──────────────────────────────────────────────────────────────
    def _trim(self, ip: str, now: float) -> deque:
        q = self._ev[ip]
        while q and q[0][0] < now - self.window_s:
            q.popleft()
        return q

    def on_packet(self, ip: str, port: int, proto: int, ts: float) -> None:
        """Remember a connection as established if it existed before escalation."""
        with self._lock:
            if ip not in self._escalated_at:
                self._established.add((ip, port, proto))

    def on_verdict(self, ip: str, port: int, proto: int, ts: float, attack: bool) -> None:
        with self._lock:
            self._trim(ip, ts).append((ts, "a" if attack else "v"))
            k = (ip, port, proto)
            self._benign_run[k] = 0 if attack else self._benign_run.get(k, 0) + 1

    def on_close(self, ip: str, port: int, proto: int) -> None:
        with self._lock:
            self._benign_run.pop((ip, port, proto), None)

    def on_block(self, ip: str, port: int, proto: int, ts: float) -> bool:
        """Record a block. Return True when this block escalates the address."""
        with self._lock:
            q = self._trim(ip, ts)
            q.append((ts, "b"))
            self._benign_run.pop((ip, port, proto), None)
            if not self.escalate_after or ip in self._escalated_at:
                return False
            if sum(1 for _, k in q if k == "b") < self.escalate_after:
                return False
            if self.protect and self._protected(ip):
                return False
            self._escalated_at[ip] = ts
            return True

    # ── queries ──────────────────────────────────────────────────────────────
    def _protected(self, ip: str) -> int:
        return sum(1 for (i, _, _), n in self._benign_run.items() if i == ip and n >= self.protect_after)

    def escalated(self, ip: str) -> bool:
        return ip in self._escalated_at

    def drop_new(self, ip: str, port: int, proto: int) -> bool:
        """True if this packet opens or continues a post-escalation connection."""
        with self._lock:
            return ip in self._escalated_at and (ip, port, proto) not in self._established

    def context(self, ip: str, now: float, allowlisted: bool = False) -> Context:
        with self._lock:
            q = self._trim(ip, now)
            n = sum(1 for _, k in q if k in ("v", "a"))
            a = sum(1 for _, k in q if k == "a")
            b = sum(1 for _, k in q if k == "b")
            p = self._protected(ip)
        risk = "hostile" if b else ("watch" if a else "clear")
        return Context(int(self.window_s), n, a, b, p, allowlisted, risk, int(now * 1000))

    def export(self, ips, now: float, allow: set[str] | None = None) -> dict:
        allow = allow or set()
        return {ip: self.context(ip, now, ip in allow).as_dict() for ip in ips}

    def known_ips(self) -> list[str]:
        with self._lock:
            return list(self._ev.keys())
