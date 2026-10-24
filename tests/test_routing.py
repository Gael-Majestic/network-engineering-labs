from pathlib import Path

from netlabs.routing import INFINITY, DistanceVectorNetwork, forwarding_table, load_topology, shortest_path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_dijkstra_prefers_cheaper_multi_hop_path():
    topo = load_topology(EXAMPLES / "campus.json")
    assert shortest_path(topo, "R1", "R4") == ["R1", "R2", "R3", "R4"]
    table = forwarding_table(topo, "R1")
    assert table["R4"] == ("R2", 3)
    assert table["R5"] == ("R2", 4)


def test_link_state_and_distance_vector_agree():
    topo = load_topology(EXAMPLES / "campus.json")
    dv = DistanceVectorNetwork(load_topology(EXAMPLES / "campus.json"))
    dv.converge()
    for router in topo:
        for dest, (_, cost) in forwarding_table(topo, router).items():
            assert dv.route(router, dest)[0] == cost


def _line():
    return load_topology(EXAMPLES / "line.json")  # A - B - C, cost 1 each


def test_count_to_infinity_without_split_horizon():
    net = DistanceVectorNetwork(_line())
    net.converge()
    assert net.route("A", "C") == (2, "B")
    net.fail_link("B", "C")
    rounds = net.converge()
    assert rounds > 10  # bad news travels slowly: A and B bounce the route between them
    assert net.route("A", "C")[0] == INFINITY
    assert net.route("B", "C")[0] == INFINITY


def test_split_horizon_and_poison_reverse_fix_the_line():
    for options in ({"split_horizon": True}, {"poison_reverse": True}):
        net = DistanceVectorNetwork(_line(), **options)
        net.converge()
        net.fail_link("B", "C")
        assert net.converge() <= 2
        assert net.route("A", "C")[0] == INFINITY
