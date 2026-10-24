import pytest

from netlabs.subnet import Subnet
from netlabs.vlsm import plan, prefix_for_hosts, utilisation


def test_prefix_for_hosts():
    assert prefix_for_hosts(200) == 24
    assert prefix_for_hosts(254) == 24
    assert prefix_for_hosts(255) == 23
    assert prefix_for_hosts(2) == 30
    assert prefix_for_hosts(2, point_to_point=True) == 31


def test_campus_plan_is_aligned_and_disjoint():
    base = Subnet.parse("10.20.0.0/22")
    needs = {"Staff": 300, "Students": 200, "Servers": 50, "Printers": 20, "WAN-1": 2, "WAN-2": 2}
    allocations = plan(base, needs)
    by_name = {a.name: str(a.subnet) for a in allocations}
    assert by_name == {
        "Staff": "10.20.0.0/23",
        "Students": "10.20.2.0/24",
        "Servers": "10.20.3.0/26",
        "Printers": "10.20.3.64/27",
        "WAN-1": "10.20.3.96/30",
        "WAN-2": "10.20.3.100/30",
    }
    for i, a in enumerate(allocations):
        assert a.subnet.usable_hosts >= a.hosts_needed
        assert a.subnet.network in base
        assert a.subnet.network % a.subnet.num_addresses == 0
        for b in allocations[i + 1 :]:
            assert not a.subnet.overlaps(b.subnet)
    assert 0.7 < utilisation(allocations, base) < 1


def test_block_too_small_explains_why():
    with pytest.raises(ValueError, match="too small"):
        plan(Subnet.parse("192.168.0.0/24"), {"A": 200, "B": 100})
