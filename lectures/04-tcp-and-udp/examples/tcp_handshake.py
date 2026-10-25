"""Lecture 4, example 1: TCP and UDP in a packet capture.

We write a small capture file (the same sample `netlabs sample` produces), read it back with the
repository's pcap reader, and follow the conversations packet by packet, as you would in Wireshark:

* a TCP connection: three-way handshake, request, response, and the FIN teardown;
* a second connection attempt to a port that is now closed: the server answers with RST;
* a SYN that gets no answer at all (a firewall silently dropping it);
* a DNS query and answer over UDP: two packets, no handshake, no teardown.

Run:  python lectures/04-tcp-and-udp/examples/tcp_handshake.py
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from netlabs.flows import build_flows
from netlabs.pcap import PROTO_TCP, read_pcap
from netlabs.sample import write_sample_capture


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        capture = Path(tmp) / "sample.pcap"
        write_sample_capture(capture)
        packets = list(read_pcap(capture))

    client = packets[0].src
    print(f"{'time':>7}  {'direction':<11}{'proto':<6}{'ports':<14}{'flags':<10}{'payload':>8}")
    for p in packets:
        direction = "->" if p.src == client else "<-"
        proto = "TCP" if p.proto == PROTO_TCP else "UDP"
        flags = p.flag_names() if p.proto == PROTO_TCP else ""
        ports = f"{p.sport}>{p.dport}"
        print(f"{p.ts:7.3f}  {direction:<11}{proto:<6}{ports:<14}{flags:<10}{p.payload_len:>8}")

    tcp = [p for p in packets if p.proto == PROTO_TCP and p.sport in (50000, 80) and p.ts < 2]
    handshake = [p.flag_names() for p in tcp[:3]]
    rtt_ms = (tcp[1].ts - tcp[0].ts) * 1000
    teardown = [p.flag_names() for p in tcp[-3:]]
    udp = [p for p in packets if p.proto != PROTO_TCP]

    print(f"\nhandshake: {' / '.join(handshake)}  (the SYN -> SYN,ACK gap measures one round trip: {rtt_ms:.0f} ms)")
    print(f"teardown:  {' / '.join(teardown)}")
    print(f"UDP DNS:   {len(udp)} packets in total; the TCP connection needed {len(tcp)} for one small request")

    flows = build_flows(packets)
    print(f"\nThe flow builder groups the {len(packets)} packets into {len(flows)} conversations (flows):")
    for flow in flows:
        src, sport, dst, dport, _ = flow.key
        ending = f"closed by {flow.closed_by}" if flow.closed else "never closed"
        print(f"  {src}:{sport} <-> {dst}:{dport}  {flow.fwd_packets}+{flow.bwd_packets} packets, {ending}")

    # The claims of the lecture, checked:
    assert handshake == ["SYN", "SYN,ACK", "ACK"], "the three-way handshake"
    assert teardown == ["FIN,ACK", "FIN,ACK", "ACK"], "each side closes its direction with FIN"
    assert any("RST" in p.flag_names() for p in packets), "a closed port answers a SYN with RST"
    assert len(udp) == 2, "UDP: one request, one response, no connection set-up"
    assert len(flows) == 4, "connection, refused attempt, unanswered SYN, DNS exchange"


if __name__ == "__main__":
    main()
