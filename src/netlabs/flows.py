"""Group packets into bidirectional flows and compute per-flow features.

A *flow* is the conversation between two endpoints over one transport connection, identified by
the 5-tuple (addresses, ports, protocol) in either direction. The first packet seen fixes the
*forward* direction.

Where a flow ends matters more than it seems. Some widely used flow meters end a TCP flow at the
first FIN and ignore RST, which splits one connection into several records (Engelen, Rimmer &
Joosen, 2021). The rules used here follow TCP connection semantics (RFC 9293):

1. A TCP flow is *closed* by a RST, or once both sides have sent a FIN.
2. Packets that arrive for a closed flow without SYN (the last ACKs, retransmitted FINs) still
   belong to it; only a new SYN opens a new flow on the same 5-tuple.
3. Every flow also ends after an *active timeout* (measured from its first packet) and an *idle
   timeout* (measured from its last packet); UDP flows end only by timeouts.
4. One-packet flows are kept: a lone SYN to a closed port, or one DNS query, is real traffic.
"""

from __future__ import annotations

import csv
import math
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .pcap import ACK, FIN, PROTO_TCP, RST, SYN, Packet

Key = tuple[str, int, str, int, int]


@dataclass
class _Running:
    """Running mean and variance (Welford's method), so no packet list is stored."""

    n: int = 0
    mean: float = 0.0
    m2: float = 0.0
    lo: float = math.inf
    hi: float = -math.inf

    def add(self, x: float) -> None:
        self.n += 1
        delta = x - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (x - self.mean)
        self.lo = min(self.lo, x)
        self.hi = max(self.hi, x)

    @property
    def std(self) -> float:
        return math.sqrt(self.m2 / self.n) if self.n else 0.0


@dataclass
class Flow:
    key: Key  # forward direction: (src, sport, dst, dport, proto)
    start: float
    last: float
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_payload: int = 0
    bwd_payload: int = 0
    flag_counts: dict[str, int] = field(default_factory=lambda: {"SYN": 0, "FIN": 0, "RST": 0, "ACK": 0})
    init_win_fwd: int = -1
    init_win_bwd: int = -1
    fin_fwd: bool = False
    fin_bwd: bool = False
    closed_by: str = ""
    sizes: _Running = field(default_factory=_Running)
    iat: _Running = field(default_factory=_Running)

    @property
    def closed(self) -> bool:
        return bool(self.closed_by)

    def add(self, pkt: Packet, forward: bool) -> None:
        if self.fwd_packets + self.bwd_packets:
            self.iat.add(pkt.ts - self.last)
        self.last = pkt.ts
        self.sizes.add(pkt.ip_len)
        if forward:
            self.fwd_packets += 1
            self.fwd_bytes += pkt.ip_len
            self.fwd_payload += pkt.payload_len
        else:
            self.bwd_packets += 1
            self.bwd_bytes += pkt.ip_len
            self.bwd_payload += pkt.payload_len
        if pkt.proto != PROTO_TCP:
            return
        for bit, name in ((SYN, "SYN"), (FIN, "FIN"), (RST, "RST"), (ACK, "ACK")):
            if pkt.tcp_flags & bit:
                self.flag_counts[name] += 1
        # The first window each side advertises (one value per direction, not the last one seen).
        if forward and self.init_win_fwd < 0:
            self.init_win_fwd = pkt.window
        if not forward and self.init_win_bwd < 0:
            self.init_win_bwd = pkt.window
        if pkt.tcp_flags & RST and not self.closed:
            self.closed_by = "rst"
        if pkt.tcp_flags & FIN:
            if forward:
                self.fin_fwd = True
            else:
                self.fin_bwd = True
            if self.fin_fwd and self.fin_bwd and not self.closed:
                self.closed_by = "fin"

    def features(self) -> dict[str, object]:
        src, sport, dst, dport, proto = self.key
        duration = self.last - self.start
        packets = self.fwd_packets + self.bwd_packets
        total_bytes = self.fwd_bytes + self.bwd_bytes
        return {
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "proto": "tcp" if proto == PROTO_TCP else "udp",
            "start": round(self.start, 6),
            "duration": round(duration, 6),
            "fwd_packets": self.fwd_packets,
            "bwd_packets": self.bwd_packets,
            "fwd_bytes": self.fwd_bytes,
            "bwd_bytes": self.bwd_bytes,
            "fwd_payload": self.fwd_payload,
            "bwd_payload": self.bwd_payload,
            "pkt_size_mean": round(self.sizes.mean, 3),
            "pkt_size_std": round(self.sizes.std, 3),
            "pkt_size_min": self.sizes.lo,
            "pkt_size_max": self.sizes.hi,
            "iat_mean": round(self.iat.mean, 6),
            "iat_std": round(self.iat.std, 6),
            # A zero-duration flow has no defined rate; report 0 rather than infinity or blank.
            "bytes_per_s": round(total_bytes / duration, 3) if duration > 0 else 0.0,
            "packets_per_s": round(packets / duration, 3) if duration > 0 else 0.0,
            "syn": self.flag_counts["SYN"],
            "fin": self.flag_counts["FIN"],
            "rst": self.flag_counts["RST"],
            "ack": self.flag_counts["ACK"],
            "init_win_fwd": self.init_win_fwd,
            "init_win_bwd": self.init_win_bwd,
            "closed_by": self.closed_by or "timeout",
        }


@dataclass
class FlowTable:
    """Assigns packets to flows. Feed packets in time order with :meth:`add`."""

    active_timeout: float = 120.0
    idle_timeout: float = 60.0
    _open: dict[Key, Flow] = field(default_factory=dict)
    _done: list[Flow] = field(default_factory=list)

    def add(self, pkt: Packet) -> None:
        fwd: Key = (pkt.src, pkt.sport, pkt.dst, pkt.dport, pkt.proto)
        bwd: Key = (pkt.dst, pkt.dport, pkt.src, pkt.sport, pkt.proto)
        key = fwd if fwd in self._open else bwd if bwd in self._open else None
        if key is not None:
            flow = self._open[key]
            expired = pkt.ts - flow.start > self.active_timeout or pkt.ts - flow.last > self.idle_timeout
            # Rule 2: after a close, only a SYN (without ACK) starts a new connection.
            reopened = flow.closed and pkt.tcp_flags & SYN and not pkt.tcp_flags & ACK
            if expired or reopened:
                self._done.append(self._open.pop(key))
                key = None
        if key is None:
            key = fwd
            self._open[key] = Flow(key=key, start=pkt.ts, last=pkt.ts)
        self._open[key].add(pkt, forward=(key == fwd))

    def finish(self) -> list[Flow]:
        """Close every remaining flow and return all flows ordered by start time."""
        self._done.extend(self._open.values())
        self._open.clear()
        return sorted(self._done, key=lambda f: (f.start, f.key))


def build_flows(packets: Iterable[Packet], active_timeout: float = 120.0, idle_timeout: float = 60.0) -> list[Flow]:
    table = FlowTable(active_timeout=active_timeout, idle_timeout=idle_timeout)
    for pkt in sorted(packets, key=lambda p: p.ts):
        table.add(pkt)
    return table.finish()


def write_csv(flows: Iterable[Flow], path: str | Path) -> int:
    rows: Iterator[dict[str, object]] = (f.features() for f in flows)
    count = 0
    with open(path, "w", newline="", encoding="utf-8") as out:
        writer = None
        for row in rows:
            if writer is None:
                writer = csv.DictWriter(out, fieldnames=list(row))
                writer.writeheader()
            writer.writerow(row)
            count += 1
    return count
