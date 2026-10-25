"""Lecture 4, example 2: TCP congestion control and the bandwidth-delay product.

1. The congestion window. A TCP sender may only have `cwnd` unacknowledged segments in flight.
   Following RFC 5681 (Reno), per round trip:
     * slow start: cwnd doubles until it reaches the slow-start threshold (ssthresh);
     * congestion avoidance: cwnd grows by one segment per round trip;
     * three duplicate ACKs (one segment lost, later ones arrived): fast retransmit; ssthresh and
       cwnd become half of cwnd ("multiplicative decrease");
     * retransmission timeout (nothing arrives): ssthresh = cwnd / 2 and cwnd = 1, slow start again.
   The result is the classic sawtooth.
2. The bandwidth-delay product. To keep a link busy, the sender needs bandwidth x round-trip time
   bytes in flight. The original 16-bit TCP window caps that at 64 KiB, so on long, fast paths the
   window, not the link, limits throughput; window scaling (RFC 7323) fixes this.

Run:  python lectures/04-tcp-and-udp/examples/congestion_control.py
"""

from __future__ import annotations

LOSS_AT = {11: "3 dup ACKs", 22: "timeout"}  # events at these round trips


def reno(rounds: int = 30, ssthresh: int = 32) -> list[tuple[int, int, str, str]]:
    cwnd = 1
    history = []
    for rtt in range(1, rounds + 1):
        phase = "slow start" if cwnd < ssthresh else "avoidance"
        event = LOSS_AT.get(rtt, "")
        history.append((rtt, cwnd, phase, event))
        if event == "3 dup ACKs":
            ssthresh = max(cwnd // 2, 2)
            cwnd = ssthresh
        elif event == "timeout":
            ssthresh = max(cwnd // 2, 2)
            cwnd = 1
        elif cwnd < ssthresh:
            cwnd = min(cwnd * 2, ssthresh)
        else:
            cwnd += 1
    return history


def main() -> None:
    history = reno()
    print("1. TCP Reno congestion window, one row per round trip (MSS = segments)\n")
    for rtt, cwnd, phase, event in history:
        marker = f"  <- {event}" if event else ""
        print(f"  RTT {rtt:>2}  cwnd {cwnd:>3}  {phase:<11} {'#' * cwnd}{marker}")

    print("\n2. Bandwidth-delay product")
    bandwidth_bps, rtt_s = 100e6, 0.050  # 100 Mbit/s, 50 ms (for example Cape Town - Johannesburg and back)
    bdp_bytes = bandwidth_bps * rtt_s / 8
    max_window = 65_535  # the largest window a 16-bit field can announce
    capped_bps = max_window * 8 / rtt_s
    scale = 0
    while max_window << scale < bdp_bytes:
        scale += 1
    print(f"   100 Mbit/s x 50 ms = {bdp_bytes:,.0f} bytes must be in flight to fill the link")
    print(f"   with a 64 KiB window the sender can reach only {capped_bps / 1e6:.1f} Mbit/s")
    print(f"   window scale factor {scale} (x{2**scale}) allows {max_window << scale:,} bytes")

    cwnd = {rtt: c for rtt, c, _, _ in history}
    # The claims of the lecture, checked:
    assert [cwnd[r] for r in range(1, 7)] == [1, 2, 4, 8, 16, 32], "slow start doubles every round trip"
    assert cwnd[9] == cwnd[8] + 1, "congestion avoidance adds one segment per round trip"
    assert cwnd[12] == cwnd[11] // 2, "three duplicate ACKs halve the window"
    assert cwnd[23] == 1, "a timeout sends the window back to one segment"
    assert bdp_bytes == 625_000 and capped_bps < 11e6, "on long fat paths the window limits throughput"
    assert scale == 4, "RFC 7323 window scaling: the window field counts in units of 2^scale bytes"


if __name__ == "__main__":
    main()
