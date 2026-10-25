"""Lecture 3, example 2: link state versus distance vector, using this repository's netlabs code.

1. Link state (the idea behind OSPF). Every router knows the whole map of the campus network
   (examples/campus.json) and runs Dijkstra's algorithm. R1's direct link to R4 is slow (cost 10),
   so traffic goes round it. When the R3-R4 link fails, every router recomputes from the new map at
   once.
2. Distance vector (the idea behind RIP). Routers only exchange their tables with neighbours. On the
   line A - B - C, when B-C fails, A keeps advertising the route to C that it learned from B, and the
   two routers bounce the bad news back and forth until the metric reaches RIP's infinity, 16:
   "counting to infinity". Split horizon (do not advertise a route back to the neighbour you
   learned it from) fixes this case.

Run:  python lectures/03-routing/examples/routing_protocols.py
"""

from __future__ import annotations

from pathlib import Path

from netlabs.routing import INFINITY, DistanceVectorNetwork, forwarding_table, load_topology, remove_link, shortest_path

EXAMPLES = Path(__file__).resolve().parents[3] / "examples"


def count_to_infinity(split_horizon: bool) -> int:
    network = DistanceVectorNetwork(load_topology(EXAMPLES / "line.json"), split_horizon=split_horizon)
    network.converge()
    assert network.route("A", "C") == (2, "B"), "before the failure A reaches C through B"
    network.fail_link("B", "C")
    rounds = network.converge()
    assert network.route("A", "C")[0] == INFINITY and network.route("B", "C")[0] == INFINITY
    return rounds


def main() -> None:
    campus = load_topology(EXAMPLES / "campus.json")
    print("1. Link state on the campus network: R1's forwarding table")
    table = forwarding_table(campus, "R1")
    for destination, (hop, cost) in sorted(table.items()):
        print(f"   to {destination}: next hop {hop}, cost {cost}")
    before = shortest_path(campus, "R1", "R4")
    print(f"   path R1 -> R4: {' - '.join(before)} (avoids the direct link of cost 10)")
    remove_link(campus, "R3", "R4")
    after = shortest_path(campus, "R1", "R4")
    print(f"   R3-R4 fails; every router recomputes from the new map: {' - '.join(after)}")

    print("\n2. Distance vector on A - B - C, then the B-C link fails")
    slow = count_to_infinity(split_horizon=False)
    fast = count_to_infinity(split_horizon=True)
    print(f"   plain distance vector:  {slow} rounds of updates before C is declared unreachable (metric {INFINITY})")
    print(f"   with split horizon:     {fast} round(s)")

    # The claims of the lecture, checked:
    assert table["R4"] == ("R2", 3) and before == ["R1", "R2", "R3", "R4"], "the cheapest path, not the fewest hops"
    assert after == ["R1", "R2", "R3", "R5", "R4"], "link state reroutes around the failure"
    assert slow > 5, "without split horizon the routers count to infinity"
    assert fast < slow, "split horizon removes the loop in this topology"


if __name__ == "__main__":
    main()
