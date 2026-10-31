"""Lecture 5, example 1: from hundreds of alerts to a few incidents.

A SIEM receives events from many sensors. One morning's feed holds IDS alerts, firewall denies and
failed logons. Read one by one, they bury the analyst. Correlation groups them:

1. normalise every event to (time, source, destination, kind);
2. group events from the same source that are less than 10 minutes apart into one candidate incident;
3. rank incidents by what they touched (asset criticality, 1 to 5) times the evidence they carry:
   one point per attack stage shown (a scan followed by an exploitation attempt is worse than either
   alone), and one more for repetition (150 failed logons are automated; one is a typo).

Run:  python lectures/05-monitoring-and-sharing-data/examples/alert_correlation.py
"""

from __future__ import annotations

import random
from dataclasses import dataclass

GAP_S = 600  # events further apart than this start a new incident
CRITICALITY = {"10.0.5.10": ("domain controller", 5), "192.0.2.80": ("web server", 3), "10.0.1.20": ("laptop", 1)}
STAGE = {"port scan": "reconnaissance", "path traversal": "exploitation", "failed logon": "credential access"}


@dataclass(frozen=True)
class Event:
    t: float  # seconds since 08:00
    sensor: str
    src: str
    dst: str
    kind: str


def morning(rng: random.Random) -> list[Event]:
    events = []
    # An internet scanner probes the web server, then tries path traversal.
    events += [Event(600 + i * 0.5, "firewall", "203.0.113.45", "192.0.2.80", "port scan") for i in range(300)]
    events += [Event(900 + i * 20, "ids", "203.0.113.45", "192.0.2.80", "path traversal") for i in range(12)]
    # A compromised laptop guesses passwords against the domain controller.
    events += [Event(5400 + i * 3, "auth", "10.0.1.20", "10.0.5.10", "failed logon") for i in range(150)]
    # Background noise: a user mistypes a password now and then; scanners from everywhere.
    events += [Event(rng.uniform(0, 14400), "auth", "10.0.1.33", "10.0.5.10", "failed logon") for _ in range(4)]
    events += [
        Event(rng.uniform(0, 14400), "firewall", f"198.51.100.{rng.randint(1, 254)}", "192.0.2.80", "port scan")
        for _ in range(40)
    ]
    return sorted(events, key=lambda e: e.t)


def correlate(events: list[Event]) -> list[list[Event]]:
    incidents: list[list[Event]] = []
    open_by_source: dict[str, list[Event]] = {}
    for e in events:
        current = open_by_source.get(e.src)
        if current is None or e.t - current[-1].t > GAP_S:
            current = open_by_source[e.src] = []
            incidents.append(current)
        current.append(e)
    return incidents


def priority(incident: list[Event]) -> int:
    stages = {STAGE[e.kind] for e in incident}
    asset = max(CRITICALITY.get(e.dst, ("", 1))[1] for e in incident)
    repeated = len(incident) >= 10  # many events of one kind: automated, not a mistyped password
    return asset * (len(stages) + repeated)


def main() -> None:
    events = morning(random.Random(12))
    incidents = sorted(correlate(events), key=priority, reverse=True)
    print(
        f"{len(events)} events from {len({e.sensor for e in events})} sensors -> {len(incidents)} candidate incidents\n"
    )
    print("Top of the queue:")
    for inc in incidents[:3]:
        first, last = inc[0].t, inc[-1].t
        target = CRITICALITY.get(inc[0].dst, (inc[0].dst, 0))[0]
        stages = " -> ".join(dict.fromkeys(STAGE[e.kind] for e in inc))
        print(
            f"   priority {priority(inc):>2}  {inc[0].src:<14} -> {target:<18} {len(inc):>3} events over {(last - first) / 60:4.0f} min: {stages}"
        )
    low = [i for i in incidents if priority(i) <= 5]
    print(
        f"\n{len(low)} low-priority incidents (single scans, single mistyped passwords) can wait or be closed in bulk."
    )

    top_two = {incidents[0][0].src, incidents[1][0].src}
    assert top_two == {"203.0.113.45", "10.0.1.20"}, "the two real attacks lead the queue"
    assert len(incidents) < len(events) / 5, "correlation cuts the analyst's queue several-fold"


if __name__ == "__main__":
    main()
