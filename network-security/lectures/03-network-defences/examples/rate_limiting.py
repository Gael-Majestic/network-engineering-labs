"""Lecture 3, example 1: token-bucket rate limiting against a flood, and where it stops helping.

A server can process 500 packets per second. Twenty legitimate clients send 5 packets per second each
(100 in total); an attacker sends 2,000. Three policies sit in front of the server:

* none: the server takes what arrives, and drops at random what it cannot process;
* per source: a token bucket per source address (10 packets/s, bursts of 20);
* aggregate: one bucket for all traffic (500 packets/s), which protects the server's CPU.

They are tried against one attacking address, then against the same flood with spoofed sources. The
token bucket is the standard shaper of routers and firewalls (and of RFC 2697's srTCM meter): tokens
arrive at a fixed rate up to a burst size, and each packet spends one.

Run:  python lectures/03-network-defences/examples/rate_limiting.py
"""

from __future__ import annotations

import random
from collections.abc import Callable

CAPACITY = 500  # packets the server can process per second
SECONDS = 10


class TokenBucket:
    def __init__(self, rate: float, burst: float) -> None:
        self.rate, self.burst = rate, burst
        self.tokens, self.last = burst, 0.0

    def allow(self, t: float) -> bool:
        self.tokens = min(self.burst, self.tokens + (t - self.last) * self.rate)
        self.last = t
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


def traffic(rng: random.Random, spoofed: bool) -> list[tuple[float, str, bool]]:
    """(time, source, is_legit) for every packet."""
    packets = [(rng.uniform(0, SECONDS), f"198.51.100.{c}", True) for c in range(1, 21) for _ in range(5 * SECONDS)]
    for _ in range(2000 * SECONDS):
        src = f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(256)}" if spoofed else "203.0.113.66"
        packets.append((rng.uniform(0, SECONDS), src, False))
    return sorted(packets)


def run(packets: list[tuple[float, str, bool]], policy: str, rng: random.Random) -> tuple[float, int, int]:
    """Returns (share of legit packets processed, attack packets processed per second, buckets held)."""
    buckets: dict[str, TokenBucket] = {}
    aggregate = TokenBucket(CAPACITY, CAPACITY / 10)
    passes: Callable[[float, str], bool] = {
        "none": lambda t, src: True,
        "per source": lambda t, src: buckets.setdefault(src, TokenBucket(10, 20)).allow(t),
        "aggregate": lambda t, src: aggregate.allow(t),
    }[policy]
    passed = [(t, legit) for t, src, legit in packets if passes(t, src)]
    processed_legit = processed_attack = 0
    for second in range(SECONDS):
        window = [legit for t, legit in passed if second <= t < second + 1]
        keep = min(1.0, CAPACITY / max(len(window), 1))  # overload: the server drops at random
        kept = [legit for legit in window if rng.random() < keep]
        processed_legit += sum(kept)
        processed_attack += len(kept) - sum(kept)
    legit_sent = sum(legit for _, _, legit in packets)
    return processed_legit / legit_sent, processed_attack // SECONDS, len(buckets)


def main() -> None:
    rng = random.Random(6)
    results = {}
    for spoofed in (False, True):
        packets = traffic(rng, spoofed)
        label = "spoofed sources" if spoofed else "one attacking address"
        print(f"{'2' if spoofed else '1'}. Flood of 2,000 packets/s from {label}")
        for policy in ("none", "per source", "aggregate"):
            share, attack, held = run(packets, policy, rng)
            results[spoofed, policy] = share, held
            print(
                f"   {policy:<11} legit traffic served {share:6.1%}   attack packets processed {attack:>4}/s   buckets {held:>6,}"
            )
        print()

    print("3. What the numbers say")
    print("   - per-source limits defeat a few heavy sources, and fail completely once sources are spoofed;")
    print("   - against spoofing, they also cost the defender one bucket per fake address (state exhaustion);")
    print("   - an aggregate limit saves the server, but legitimate users lose as much as without it.")
    assert results[False, "none"][0] < 0.3, "an overloaded server drops legitimate traffic too"
    assert results[False, "per source"][0] > 0.99, "one heavy source is easy to limit"
    assert results[True, "per source"][0] < 0.3, "spoofed sources each get a fresh bucket"
    assert results[True, "per source"][1] > 15_000, "the bucket table grows with every fake address"
    assert abs(results[True, "aggregate"][0] - results[True, "none"][0]) < 0.05, (
        "aggregate limits do not pick out the attack"
    )


if __name__ == "__main__":
    main()
