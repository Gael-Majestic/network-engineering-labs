"""A flow meter: packets in, bidirectional flows with CICFlowMeter-style features out.

A flow is the set of packets that share a 5-tuple (protocol, addresses, ports) in either direction.
The first packet's sender is the forward direction. When a flow ends is a design decision, and the
three rules below give different flows for the same packets (lecture 4):

* ``"first_fin"``: a TCP flow ends at the first FIN, as CICFlowMeter-V3 does (Engelen, Rimmer &
  Joosen, 2021). The rest of the connection becomes further flows.
* ``"both_fins"``: a TCP flow ends after an RST or after a FIN from each side. The last ACK of the
  close arrives after that, and becomes a one-packet flow of its own.
* ``"connection"``: as ``"both_fins"``, but a closed TCP flow keeps the packets that follow it until a
  new connection starts (a SYN without ACK).

Every rule also ends a flow `timeout` seconds after its first packet (120 s in CICFlowMeter).
With ``dedup_window`` set, a packet identical to one seen less than that many seconds earlier is
dropped: a capture artefact of mirrored switch ports, not traffic.

The feature names follow the CIC-DDoS2019 columns; definitions are in the lecture.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from netsec.packets import TCP, Packet

FEATURES = [
    "Protocol",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
]
RULES = ("first_fin", "both_fins", "connection")

Endpoint = tuple[str, int]


@dataclass
class Flow:
    proto: int
    forward: Endpoint  # the sender of the first packet
    packets: list[Packet] = field(default_factory=list)
    fins: set[Endpoint] = field(default_factory=set)
    closed: bool = False

    @property
    def start(self) -> float:
        return self.packets[0].ts

    def is_forward(self, p: Packet) -> bool:
        return (p.src, p.sport) == self.forward


def extract_flows(
    packets: Iterable[Packet], rule: str = "both_fins", timeout: float = 120.0, dedup_window: float | None = None
) -> list[Flow]:
    if rule not in RULES:
        raise ValueError(f"rule must be one of {RULES}")
    active: dict[tuple[int, Endpoint, Endpoint], Flow] = {}
    finished: list[Flow] = []
    last_seen: dict[Packet, float] = {}

    for p in sorted(packets, key=lambda q: q.ts):
        if dedup_window is not None:
            twin = replace(p, ts=0.0)  # the packet without its timestamp
            seen = last_seen.get(twin)
            last_seen[twin] = p.ts
            if seen is not None and p.ts - seen < dedup_window:
                continue
        a, b = (p.src, p.sport), (p.dst, p.dport)
        key = (p.proto, min(a, b), max(a, b))
        flow = active.get(key)
        if flow is not None and _ends_before(flow, p, rule, timeout):
            finished.append(active.pop(key))
            flow = None
        if flow is None:
            flow = active[key] = Flow(p.proto, a)
        flow.packets.append(p)
        if p.proto == TCP:
            if p.has("R"):
                flow.closed = True
            elif p.has("F"):
                flow.fins.add(a)
                flow.closed = rule == "first_fin" or len(flow.fins) == 2
    return sorted(finished + list(active.values()), key=lambda f: f.start)


def _ends_before(flow: Flow, p: Packet, rule: str, timeout: float) -> bool:
    if p.ts - flow.start > timeout:
        return True
    if not flow.closed:
        return False
    return rule != "connection" or (p.has("S") and not p.has("A"))


def features(flow: Flow) -> dict[str, float]:
    fwd = [p.payload for p in flow.packets if flow.is_forward(p)]
    bwd = [p.payload for p in flow.packets if not flow.is_forward(p)]
    times = [p.ts for p in flow.packets]
    gaps = [(t2 - t1) * 1e6 for t1, t2 in zip(times, times[1:], strict=False)]
    duration_s = times[-1] - times[0]
    total = sum(fwd) + sum(bwd)

    def first_window(forward: bool) -> float:
        if flow.proto != TCP:
            return -1
        side = [p.win for p in flow.packets if flow.is_forward(p) == forward]
        return side[0] if side else -1

    return {
        "Protocol": flow.proto,
        "Flow Duration": duration_s * 1e6,
        "Total Fwd Packets": len(fwd),
        "Total Backward Packets": len(bwd),
        "Total Length of Fwd Packets": sum(fwd),
        "Total Length of Bwd Packets": sum(bwd),
        "Fwd Packet Length Max": max(fwd, default=0),
        "Fwd Packet Length Mean": statistics.fmean(fwd) if fwd else 0.0,
        "Fwd Packet Length Std": _sample_std(fwd),
        "Bwd Packet Length Max": max(bwd, default=0),
        "Bwd Packet Length Mean": statistics.fmean(bwd) if bwd else 0.0,
        "Flow Bytes/s": total / duration_s if duration_s > 0 else float("inf"),
        "Flow Packets/s": len(times) / duration_s if duration_s > 0 else float("inf"),
        "Flow IAT Mean": statistics.fmean(gaps) if gaps else 0.0,
        "Flow IAT Std": _sample_std(gaps),
        "Init_Win_bytes_forward": first_window(True),
        "Init_Win_bytes_backward": first_window(False),
    }


def _sample_std(values: list[int] | list[float]) -> float:
    """Sample standard deviation (n - 1), 0 for fewer than two values. Floating point, unlike
    statistics.stdev, which computes exactly with fractions and is far too slow for floods."""
    if len(values) < 2:
        return 0.0
    mean = statistics.fmean(values)
    return math.sqrt(sum((v - mean) ** 2 for v in values) / (len(values) - 1))
