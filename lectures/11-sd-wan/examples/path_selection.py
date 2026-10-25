"""Lecture 11, example 1: application-aware path selection, the core of SD-WAN.

A branch office reaches headquarters over three transports: MPLS, broadband internet and LTE. The
SD-WAN edge sends a probe down every tunnel each second and keeps a rolling average of latency,
jitter and loss. Each application class has an SLA and a list of preferred transports; traffic uses
the first preferred transport that currently meets its SLA.

Over 100 seconds two things go wrong:
  t = 20-40  MPLS BROWNOUT: the link stays up, but loss rises to 3% and jitter to 45 ms
  t = 60-80  broadband OUTAGE: the cable is cut

A traditional router routes everything over MPLS while the link is up and fails over only when it
goes down. It cannot see a brownout. We count the seconds each application spends on a path that
violates its SLA, with each approach.

Run:  python lectures/11-sd-wan/examples/path_selection.py
"""

from __future__ import annotations

import random
from collections import deque
from dataclasses import dataclass

WINDOW = 5  # probes in the rolling average: smaller reacts faster but flaps more
BASE = {"MPLS": (40, 2, 0.1), "broadband": (25, 5, 0.3), "LTE": (60, 12, 0.5)}  # latency ms, jitter ms, loss %


@dataclass(frozen=True)
class SLA:
    name: str
    latency: float
    jitter: float
    loss: float
    preference: tuple[str, ...]

    def met_by(self, metrics: tuple[float, float, float]) -> bool:
        latency, jitter, loss = metrics
        return latency <= self.latency and jitter <= self.jitter and loss <= self.loss


CLASSES = [
    SLA("voice", latency=150, jitter=30, loss=1, preference=("MPLS", "broadband", "LTE")),
    SLA("business app", latency=250, jitter=100, loss=2, preference=("MPLS", "broadband", "LTE")),
    SLA("backup", latency=1000, jitter=1000, loss=5, preference=("broadband", "MPLS")),  # never the metered LTE
]


def measure(link: str, t: int, rng: random.Random) -> tuple[float, float, float]:
    """One probe's result: the link's normal behaviour plus noise, and the two incidents."""
    latency, jitter, loss = BASE[link]
    latency, jitter, loss = latency + rng.uniform(-3, 3), jitter + rng.uniform(-1, 1), loss + rng.uniform(0, 0.2)
    if link == "MPLS" and 20 <= t < 40:
        latency, jitter, loss = latency + 30, 45, 3.0  # congestion in the provider's network
    if link == "broadband" and 60 <= t < 80:
        loss = 100.0  # the cable is cut: every probe is lost
    return latency, jitter, loss


def average(samples: deque[tuple[float, float, float]]) -> tuple[float, float, float]:
    return tuple(sum(values) / len(values) for values in zip(*samples, strict=True))  # type: ignore[return-value]


def choose_sdwan(sla: SLA, window: dict[str, tuple[float, float, float]]) -> str:
    for link in sla.preference:
        if sla.met_by(window[link]):
            return link
    return min(sla.preference, key=lambda link: window[link][2])  # nothing meets the SLA: least loss


def choose_traditional(window: dict[str, tuple[float, float, float]]) -> str:
    """Routing protocol + BFD: a link is either up or down. MPLS is primary for everything."""
    for link in ("MPLS", "broadband", "LTE"):
        if window[link][2] < 100:  # "up" means some keepalives get through (here: the latest probe)
            return link
    return "LTE"


def main() -> None:
    rng = random.Random(11)
    history = {link: deque(maxlen=WINDOW) for link in BASE}
    current = {sla.name: sla.preference[0] for sla in CLASSES}
    violations = {(sla.name, mode): 0 for sla in CLASSES for mode in ("traditional", "SD-WAN")}
    voice_path_at: dict[int, str] = {}

    print("Path changes made by the SD-WAN edge:")
    for t in range(100):
        now = {link: measure(link, t, rng) for link in BASE}  # what a packet sent now would experience
        for link, sample in now.items():
            history[link].append(sample)
        window = {link: average(samples) for link, samples in history.items()}
        latest = {link: samples[-1] for link, samples in history.items()}
        for sla in CLASSES:
            path = choose_sdwan(sla, window)
            if path != current[sla.name]:
                lat, jit, loss = window[current[sla.name]]
                why = f"{current[sla.name]} averages {lat:.0f} ms, jitter {jit:.0f} ms, loss {loss:.1f}%"
                if sla.preference.index(path) < sla.preference.index(current[sla.name]):
                    why = f"the preferred {path} meets the SLA again"
                print(f"  t={t:>2}s  {sla.name:<13} {current[sla.name]:>9} -> {path:<9}  ({why})")
                current[sla.name] = path
            old_path = choose_traditional(latest)
            violations[(sla.name, "SD-WAN")] += not sla.met_by(now[path])
            violations[(sla.name, "traditional")] += not sla.met_by(now[old_path])
        voice_path_at[t] = current["voice"]

    print("\nSeconds (out of 100) each application spent on a path that broke its SLA:")
    print(f"  {'application':<14}{'traditional':>12}{'SD-WAN':>8}")
    for sla in CLASSES:
        print(f"  {sla.name:<14}{violations[(sla.name, 'traditional')]:>12}{violations[(sla.name, 'SD-WAN')]:>8}")

    # The claims of the lecture, checked:
    assert violations[("voice", "traditional")] == 20, "a brownout is invisible to up/down routing"
    assert violations[("voice", "SD-WAN")] <= 3, "SD-WAN leaves the brownout within a few probes"
    assert voice_path_at[30] == "broadband" and voice_path_at[50] == "MPLS", "it moves away and comes back"
    assert voice_path_at[70] == "MPLS", "the broadband outage does not touch voice"
    assert violations[("backup", "SD-WAN")] <= 2, "backups leave the cut cable at once"


if __name__ == "__main__":
    main()
