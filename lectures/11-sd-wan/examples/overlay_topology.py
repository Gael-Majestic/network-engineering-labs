"""Lecture 11, example 2: how many tunnels, and which way does branch-to-branch traffic go?

An SD-WAN overlay is a set of encrypted tunnels (IPsec) between the edges. Three designs:

1. hub-and-spoke: every branch has tunnels only to the hub (headquarters or a data centre);
   branch-to-branch traffic goes through the hub ("hairpinning");
2. full mesh: tunnels between every pair of sites; direct paths, but the number grows as n^2;
3. on-demand (dynamic) mesh: hub-and-spoke, plus a direct tunnel built by the controller only while
   two branches actually talk.

Each site has three transports, and tunnels form only between compatible ones: MPLS reaches only
MPLS (a private network), while broadband and LTE (both on the internet) can reach each other.

Run:  python lectures/11-sd-wan/examples/overlay_topology.py
"""

from __future__ import annotations

from itertools import combinations

TRANSPORTS = {"MPLS": "private", "broadband": "internet", "LTE": "internet"}
SITES = {  # one-way latency to Johannesburg in ms (rough, over the internet)
    "Johannesburg (hub)": 0,
    "Cape Town": 18,
    "Durban": 8,
    "Gqeberha": 14,
    "Bloemfontein": 6,
    "Windhoek": 22,
}
DIRECT = {("Cape Town", "Durban"): 20, ("Cape Town", "Gqeberha"): 10, ("Windhoek", "Cape Town"): 16}


def tunnels_per_site_pair() -> int:
    """Count compatible transport pairs: MPLS-MPLS, plus each internet transport to each other one."""
    return sum(TRANSPORTS[a] == TRANSPORTS[b] for a in TRANSPORTS for b in TRANSPORTS)


def tunnel_count(design: str, sites: int, talking_pairs: int = 0) -> int:
    per_pair = tunnels_per_site_pair()
    branches = sites - 1
    if design == "hub-and-spoke":
        return branches * per_pair
    if design == "full mesh":
        return sites * (sites - 1) // 2 * per_pair
    return (branches + talking_pairs) * per_pair  # on-demand: spokes + tunnels for active branch pairs


def latency(a: str, b: str, design: str) -> int:
    if design == "hub-and-spoke" or (a, b) not in DIRECT and (b, a) not in DIRECT:
        return SITES[a] + SITES[b]  # via the hub
    return DIRECT.get((a, b), DIRECT.get((b, a), 0))


def main() -> None:
    per_pair = tunnels_per_site_pair()
    pairs = [f"{a}-{b}" for a in TRANSPORTS for b in TRANSPORTS if TRANSPORTS[a] == TRANSPORTS[b]]
    print(f"Tunnels between two sites with all three transports: {per_pair}")
    print(f"  (this site's transport - the other site's: {', '.join(pairs)})")

    n = len(SITES)
    print(f"\n{n} sites:")
    for design in ("hub-and-spoke", "full mesh", "on-demand"):
        print(f"  {design:<14} {tunnel_count(design, n, talking_pairs=len(DIRECT)):>4} tunnels")

    print("\nBranch-to-branch latency (one way):")
    for a, b in DIRECT:
        hub, direct = latency(a, b, "hub-and-spoke"), latency(a, b, "full mesh")
        print(f"  {a + ' -> ' + b:<24} via the hub {hub:>3} ms   direct {direct:>3} ms")

    print("\nScaling (3 transports per site; on-demand assumes 5% of branch pairs talk at once):")
    print(f"  {'sites':>6} {'hub-and-spoke':>14} {'full mesh':>11} {'on-demand':>10}")
    rows = {}
    for sites in (10, 100, 1000):
        branch_pairs = len(list(combinations(range(sites - 1), 2)))
        talking = branch_pairs * 5 // 100
        rows[sites] = [tunnel_count(d, sites, talking) for d in ("hub-and-spoke", "full mesh", "on-demand")]
        print(f"  {sites:>6} {rows[sites][0]:>14,} {rows[sites][1]:>11,} {rows[sites][2]:>10,}")

    # The claims of the lecture, checked:
    assert per_pair == 5, "1 private + 2 x 2 internet combinations"
    assert tunnel_count("hub-and-spoke", n) == 25 and tunnel_count("full mesh", n) == 75
    assert latency("Cape Town", "Durban", "hub-and-spoke") == 26 > latency("Cape Town", "Durban", "full mesh")
    assert rows[1000][1] == 1000 * 999 // 2 * 5, "a full mesh grows as n^2"
    assert rows[1000][0] < rows[1000][2] < rows[1000][1], "on-demand sits between the two"


if __name__ == "__main__":
    main()
