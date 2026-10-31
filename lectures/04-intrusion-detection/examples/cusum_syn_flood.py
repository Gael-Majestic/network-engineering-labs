"""Lecture 4, example 3: anomaly detection of a low-rate SYN flood with CUSUM.

Wang, Zhang & Shin (2002) observed that in normal TCP traffic SYNs and FINs come in pairs: every
connection that opens also closes. Their detector, at a network edge, counts both in each time bin
and tracks the normalised difference

    x_n = (SYN_n - FIN_n) / F_avg          F_avg: a moving average of FIN_n

which stays near zero whatever the time of day. A SYN flood adds SYNs without FINs. The
non-parametric CUSUM (Page, 1954) accumulates evidence that x_n has risen:

    y_n = max(0, y_{n-1} + x_n - a)        alarm when y_n > h, then restart from y = 0

Here a = 0.1 is the drift allowed per bin (twice the normal spread of x_n) and h = 0.5 the alarm
threshold. Two floods of 60 extra SYNs per 20 s bin are hidden in a day whose normal traffic varies sixfold: one at night, one at the
busiest hour. A fixed threshold on the SYN count cannot catch both without false alarms; CUSUM can.

Run:  python lectures/04-intrusion-detection/examples/cusum_syn_flood.py
"""

from __future__ import annotations

import math
import random

BIN_S = 20
BINS = 24 * 3600 // BIN_S  # one day
FLOOD_SYNS = 60  # extra SYNs per bin: three per second, a low-rate attack
FLOODS = {"03:00 (quiet)": 3 * 180, "14:00 (busy)": 14 * 180}  # start bin of each 10-minute flood
FLOOD_BINS = 30
A, H = 0.1, 0.5


def day(rng: random.Random) -> tuple[list[int], list[int], list[bool]]:
    syn, fin, attack = [], [], []
    for n in range(BINS):
        hour = n * BIN_S / 3600
        load = 175 + 125 * math.sin((hour - 8) / 24 * 2 * math.pi)  # 50 at night to 300 in the afternoon
        connections = max(0, round(rng.gauss(load, math.sqrt(load))))
        closed = max(0, round(connections + rng.gauss(0, 0.05 * load)))  # FINs lag and lead a little
        flooding = any(start <= n < start + FLOOD_BINS for start in FLOODS.values())
        syn.append(connections + (FLOOD_SYNS if flooding else 0))
        fin.append(closed)
        attack.append(flooding)
    return syn, fin, attack


def cusum(syn: list[int], fin: list[int]) -> list[bool]:
    y, f_avg, alarms = 0.0, max(fin[0], 1), []
    for s, f in zip(syn, fin, strict=True):
        f_avg = 0.9 * f_avg + 0.1 * max(f, 1)
        y = max(0.0, y + (s - f) / f_avg - A)
        alarms.append(y > H)
        if y > H:
            y = 0.0  # restart after each alarm, so the evidence of one attack does not linger after it
    return alarms


def report(name: str, alarms: list[bool], attack: list[bool]) -> tuple[int, int, dict[str, int | None]]:
    false_bins = sum(a and not x for a, x in zip(alarms, attack, strict=True))
    detected = sum(a and x for a, x in zip(alarms, attack, strict=True))
    delays = {}
    for label, start in FLOODS.items():
        hit = next((n - start for n in range(start, start + FLOOD_BINS) if alarms[n]), None)
        delays[label] = hit
    shown = ", ".join(f"{k}: {'missed' if d is None else f'after {d * BIN_S} s'}" for k, d in delays.items())
    print(
        f"   {name:<28} false-alarm bins {false_bins:>4}   attack bins flagged {detected:>2}/{2 * FLOOD_BINS}   {shown}"
    )
    return false_bins, detected, delays


def main() -> None:
    rng = random.Random(10)
    syn, fin, attack = day(rng)
    normal_peak = max(s for s, a in zip(syn, attack, strict=True) if not a)
    print(f"One day in {BIN_S} s bins; normal SYNs per bin range from {min(syn)} to {normal_peak}.")
    print(f"Two 10-minute floods add {FLOOD_SYNS} SYNs per bin ({FLOOD_SYNS // BIN_S} per second).\n")

    print("1. Fixed thresholds on the SYN count")
    high = report(f"threshold {normal_peak + 1} (no false alarm)", [s > normal_peak for s in syn], attack)
    low = report("threshold 100 (catch the night)", [s > 100 for s in syn], attack)

    print("\n2. CUSUM on the normalised SYN - FIN difference")
    cus = report(f"CUSUM a = {A}, h = {H}", cusum(syn, fin), attack)

    assert high[0] == 0 and high[2]["03:00 (quiet)"] is None, "a threshold above the busy hour misses the night flood"
    assert low[0] > 500 and low[2]["03:00 (quiet)"] is not None, (
        "a threshold low enough for the night drowns in false alarms"
    )
    assert cus[0] <= 5, "CUSUM stays quiet on normal traffic at every hour"
    assert all(d is not None and d * BIN_S <= 120 for d in cus[2].values()), "and finds both floods within two minutes"


if __name__ == "__main__":
    main()
