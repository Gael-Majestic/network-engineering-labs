import struct

import pytest

from netlabs.flows import build_flows, write_csv
from netlabs.pcap import (
    ACK,
    FIN,
    PROTO_UDP,
    RST,
    SYN,
    ReadStats,
    build_frame,
    ipv4_checksum,
    read_pcap,
    write_pcap,
)
from netlabs.sample import sample_frames


def test_ipv4_checksum_known_vector():
    # Header from the worked example often used to teach RFC 1071 (checksum field zeroed).
    header = bytes.fromhex("450000730000400040110000c0a80001c0a800c7")
    assert ipv4_checksum(header) == 0xB861
    # A header with its checksum filled in sums to zero.
    filled = header[:10] + struct.pack("!H", 0xB861) + header[12:]
    assert ipv4_checksum(filled) == 0


def test_pcap_round_trip(tmp_path):
    path = tmp_path / "x.pcap"
    write_pcap(path, [(1.5, build_frame("10.0.0.1", "10.0.0.2", 1234, 80, flags=SYN, window=1000))])
    (pkt,) = list(read_pcap(path))
    assert (pkt.src, pkt.dst, pkt.sport, pkt.dport) == ("10.0.0.1", "10.0.0.2", 1234, 80)
    assert pkt.tcp_flags == SYN and pkt.window == 1000
    assert pkt.ts == pytest.approx(1.5)
    assert pkt.ip_len == 40 and pkt.payload_len == 0


def test_rejects_non_pcap(tmp_path):
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 30)  # pcapng section header
    with pytest.raises(ValueError, match="pcapng"):
        list(read_pcap(path))


def test_vlan_tag_is_skipped(tmp_path):
    frame = build_frame("10.0.0.1", "10.0.0.2", 1, 2, proto=PROTO_UDP, payload=b"hi")
    tagged = frame[:12] + b"\x81\x00\x00\x0a" + frame[12:]
    path = tmp_path / "vlan.pcap"
    write_pcap(path, [(0.0, tagged)])
    (pkt,) = list(read_pcap(path))
    assert pkt.payload_len == 2


def test_sample_capture_flows(tmp_path):
    path = tmp_path / "sample.pcap"
    write_pcap(path, sample_frames())
    stats = ReadStats()
    flows = build_flows(read_pcap(path, stats))
    assert stats.frames == stats.parsed == 13
    summary = [(f.key[1], f.key[3], f.fwd_packets, f.bwd_packets, f.features()["closed_by"]) for f in flows]
    assert summary == [
        (50000, 80, 5, 3, "fin"),  # the final ACK stays with its connection
        (50000, 80, 1, 1, "rst"),  # same ports, new SYN: a new flow
        (50001, 80, 1, 0, "timeout"),  # one-packet flow kept
        (53000, 53, 1, 1, "timeout"),  # UDP ends by timeout only
    ]
    first = flows[0].features()
    assert first["init_win_fwd"] == 64240 and first["init_win_bwd"] == 65160
    assert first["syn"] == 2 and first["fin"] == 2
    assert first["duration"] == pytest.approx(0.041)
    out = tmp_path / "flows.csv"
    assert write_csv(flows, out) == 4
    assert out.read_text().splitlines()[0].startswith("src,sport,dst,dport,proto")


def test_rst_closes_the_flow(tmp_path):
    path = tmp_path / "rst.pcap"
    write_pcap(
        path,
        [
            (0.0, build_frame("10.0.0.1", "10.0.0.2", 4000, 22, flags=SYN)),
            (0.1, build_frame("10.0.0.2", "10.0.0.1", 22, 4000, flags=RST | ACK)),
            (0.2, build_frame("10.0.0.1", "10.0.0.2", 4000, 22, flags=ACK)),  # stray ACK after RST: same flow
        ],
    )
    (flow,) = build_flows(read_pcap(path))
    assert flow.features()["closed_by"] == "rst"
    assert flow.fwd_packets == 2


def test_idle_and_active_timeouts_split_flows(tmp_path):
    udp = build_frame("10.0.0.1", "10.0.0.2", 5000, 9999, proto=PROTO_UDP, payload=b"x")
    idle = tmp_path / "idle.pcap"
    write_pcap(idle, [(t, udp) for t in (0, 10, 100)])  # 90 s silence > 60 s idle timeout
    assert [f.fwd_packets for f in build_flows(read_pcap(idle))] == [2, 1]

    busy = tmp_path / "busy.pcap"
    write_pcap(busy, [(t, udp) for t in range(0, 300, 30)])  # never idle, but longer than 120 s
    flows = build_flows(read_pcap(busy))
    assert [f.fwd_packets for f in flows] == [5, 5]
    assert all(f.last - f.start <= 120 for f in flows)


def test_fin_from_one_side_does_not_close():
    from netlabs.flows import FlowTable
    from netlabs.pcap import Packet

    table = FlowTable()
    table.add(Packet(0.0, "a", "b", 1, 2, 6, 40, 0, FIN | ACK))
    table.add(Packet(0.1, "b", "a", 2, 1, 6, 40, 10, ACK))  # half-closed: the server still sends data
    (flow,) = table.finish()
    assert not flow.closed and flow.bwd_packets == 1
