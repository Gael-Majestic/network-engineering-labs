import ipaddress
import random

import pytest

from netlabs.subnet import Subnet, int_to_ip, ip_to_int, mask_to_prefix, prefix_to_mask, summarize


def test_round_trip_and_validation():
    assert int_to_ip(ip_to_int("192.168.1.10")) == "192.168.1.10"
    for bad in ["256.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "a.b.c.d", ""]:
        with pytest.raises(ValueError):
            ip_to_int(bad)


def test_mask_conversions():
    assert prefix_to_mask(24) == ip_to_int("255.255.255.0")
    assert mask_to_prefix(ip_to_int("255.255.252.0")) == 22
    assert mask_to_prefix(0) == 0
    with pytest.raises(ValueError):
        mask_to_prefix(ip_to_int("255.0.255.0"))


def test_textbook_example():
    net = Subnet.parse("192.168.10.77/26", strict=False)
    info = net.describe()
    assert info["network"] == "192.168.10.64/26"
    assert info["broadcast"] == "192.168.10.127"
    assert info["first host"] == "192.168.10.65"
    assert info["last host"] == "192.168.10.126"
    assert info["usable hosts"] == "62"
    assert info["wildcard"] == "0.0.0.63"


def test_strict_parsing_rejects_host_bits():
    with pytest.raises(ValueError, match="host bits"):
        Subnet.parse("10.0.0.5/24")
    assert str(Subnet.parse("10.0.0.0 255.255.255.0")) == "10.0.0.0/24"


def test_point_to_point_and_host_routes():
    assert Subnet.parse("10.0.0.0/31").usable_hosts == 2  # RFC 3021
    assert Subnet.parse("10.0.0.1/32").usable_hosts == 1


@pytest.mark.parametrize("seed", range(5))
def test_matches_standard_library(seed):
    rng = random.Random(seed)
    for _ in range(1000):
        prefix = rng.randint(0, 32)
        address = rng.getrandbits(32)
        ours = Subnet.parse(f"{int_to_ip(address)}/{prefix}", strict=False)
        ref = ipaddress.ip_network(f"{int_to_ip(address)}/{prefix}", strict=False)
        assert str(ours) == str(ref)
        assert int_to_ip(ours.broadcast) == str(ref.broadcast_address)
        assert ours.num_addresses == ref.num_addresses
        assert int_to_ip(ours.mask) == str(ref.netmask)
        probe = rng.getrandbits(32)
        assert (probe in ours) == (ipaddress.ip_address(probe) in ref)


def test_split_and_supernet():
    net = Subnet.parse("10.0.0.0/24")
    halves = list(net.subnets(25))
    assert [str(s) for s in halves] == ["10.0.0.0/25", "10.0.0.128/25"]
    assert halves[1].supernet() == net


@pytest.mark.parametrize("seed", range(5))
def test_summarize_matches_standard_library(seed):
    rng = random.Random(seed)
    nets = []
    for _ in range(40):
        prefix = rng.randint(20, 28)
        base = ip_to_int("10.0.0.0") + rng.getrandbits(14) * 256
        nets.append(Subnet.parse(f"{int_to_ip(base)}/{prefix}", strict=False))
    ours = [str(n) for n in summarize(nets)]
    ref = [str(n) for n in ipaddress.collapse_addresses(ipaddress.ip_network(str(n)) for n in nets)]
    assert ours == ref


def test_summarize_classic_route_aggregation():
    nets = [Subnet.parse(f"172.16.{i}.0/24") for i in range(4)]
    assert [str(n) for n in summarize(nets)] == ["172.16.0.0/22"]
