"""The flow meter's rules, on one hand-built connection."""

from __future__ import annotations

import random

import pytest

from netsec.flows import FEATURES, extract_flows, features
from netsec.packets import Packet, dns_lookup, syn_flood, tcp_session


def connection() -> list[Packet]:
    return tcp_session(random.Random(1), "10.0.0.5", "192.0.2.80", 443, start=1.0, request=300, response=4000)


@pytest.mark.parametrize(("rule", "flows"), [("first_fin", 3), ("both_fins", 2), ("connection", 1)])
def test_the_closing_rule_decides_how_many_flows_one_connection_makes(rule: str, flows: int) -> None:
    assert len(extract_flows(connection(), rule=rule)) == flows


def test_features_of_a_complete_connection() -> None:
    (flow,) = extract_flows(connection(), rule="connection")
    f = features(flow)
    assert list(f) == FEATURES
    assert f["Protocol"] == 6
    assert f["Total Length of Fwd Packets"] == 300
    assert f["Total Length of Bwd Packets"] == 4000
    assert f["Bwd Packet Length Max"] == 1460  # 4000 bytes travel as 1460 + 1460 + 1080
    assert f["Total Fwd Packets"] + f["Total Backward Packets"] == len(connection())
    assert f["Init_Win_bytes_forward"] > 0 and f["Init_Win_bytes_backward"] > 0


def test_a_udp_flow_has_no_tcp_window() -> None:
    (flow,) = extract_flows(dns_lookup(random.Random(2), "10.0.0.5", "10.0.0.53", 0.0))
    f = features(flow)
    assert (f["Init_Win_bytes_forward"], f["Init_Win_bytes_backward"]) == (-1, -1)
    assert (f["Total Fwd Packets"], f["Total Backward Packets"]) == (1, 1)


def test_a_one_packet_flow_has_zero_duration_and_infinite_rates() -> None:
    (flow,) = extract_flows(syn_flood(random.Random(3), "192.0.2.80", 80, 0.0, count=1, rate=100))
    f = features(flow)
    assert f["Flow Duration"] == 0 and f["Flow Packets/s"] == float("inf")
    assert f["Init_Win_bytes_backward"] == -1  # the victim never answered


def test_timeout_splits_a_long_flow() -> None:
    early = Packet(0.0, "10.0.0.1", "10.0.0.2", 5000, 6000, 17, 100)
    late = Packet(200.0, "10.0.0.1", "10.0.0.2", 5000, 6000, 17, 100)
    assert len(extract_flows([early, late], timeout=120)) == 2


def test_dedup_removes_mirrored_copies_but_not_later_repeats() -> None:
    p = Packet(1.0, "10.0.0.1", "10.0.0.2", 5000, 6000, 17, 100, ip_id=7)
    copy = Packet(1.000002, "10.0.0.1", "10.0.0.2", 5000, 6000, 17, 100, ip_id=7)
    retry = Packet(1.5, "10.0.0.1", "10.0.0.2", 5000, 6000, 17, 100, ip_id=7)
    (flow,) = extract_flows([p, copy, retry], dedup_window=0.001)
    assert len(flow.packets) == 2
    (raw,) = extract_flows([p, copy, retry])
    assert len(raw.packets) == 3
