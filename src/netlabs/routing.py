"""Two families of routing protocols, reduced to their algorithms.

* **Link state** (the idea behind OSPF, RFC 2328): every router knows the whole topology and runs
  Dijkstra's shortest-path algorithm from itself. Next hops come from the first edge of each path.
* **Distance vector** (the idea behind RIP, RFC 2453): routers know only their neighbours' tables
  and apply Bellman-Ford one exchange at a time. RIP treats 16 as infinity, which is why bad news
  can take many rounds to spread ("counting to infinity"); split horizon and poison reverse
  (RFC 2453, section 3.4.3) are the classic fixes.

Topologies are undirected graphs: ``{"R1": {"R2": 10, "R3": 1}, ...}`` with positive costs.
"""

from __future__ import annotations

import heapq
import json
from dataclasses import dataclass, field
from pathlib import Path

Topology = dict[str, dict[str, int]]
INFINITY = 16  # RIP's "unreachable" metric


def load_topology(path: str | Path) -> Topology:
    """Read ``{"links": [["R1", "R2", 10], ...]}`` from JSON into an adjacency map."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    topo: Topology = {}
    for a, b, cost in data["links"]:
        add_link(topo, a, b, cost)
    return topo


def add_link(topo: Topology, a: str, b: str, cost: int) -> None:
    if cost <= 0:
        raise ValueError(f"link {a}-{b} needs a positive cost")
    topo.setdefault(a, {})[b] = cost
    topo.setdefault(b, {})[a] = cost


def remove_link(topo: Topology, a: str, b: str) -> None:
    topo[a].pop(b, None)
    topo[b].pop(a, None)


# --------------------------------------------------------------------------- link state


def dijkstra(topo: Topology, source: str) -> tuple[dict[str, int], dict[str, str]]:
    """Shortest distances from ``source`` and each node's predecessor on its path.

    Ties are broken by router name so that results are reproducible.
    """
    if source not in topo:
        raise KeyError(f"unknown router {source!r}")
    dist = {source: 0}
    prev: dict[str, str] = {}
    queue = [(0, source)]
    done: set[str] = set()
    while queue:
        d, node = heapq.heappop(queue)
        if node in done:
            continue
        done.add(node)
        for neighbour, cost in sorted(topo[node].items()):
            candidate = d + cost
            better = candidate < dist.get(neighbour, float("inf"))
            tie = candidate == dist.get(neighbour) and node < prev.get(neighbour, node)
            if better or tie:
                dist[neighbour] = candidate
                prev[neighbour] = node
                heapq.heappush(queue, (candidate, neighbour))
    return dist, prev


def forwarding_table(topo: Topology, source: str) -> dict[str, tuple[str, int]]:
    """``destination -> (next hop, cost)``: what a link-state router installs."""
    dist, prev = dijkstra(topo, source)
    table: dict[str, tuple[str, int]] = {}
    for dest in sorted(dist):
        if dest == source:
            continue
        hop = dest
        while prev[hop] != source:
            hop = prev[hop]
        table[dest] = (hop, dist[dest])
    return table


def shortest_path(topo: Topology, source: str, dest: str) -> list[str]:
    dist, prev = dijkstra(topo, source)
    if dest not in dist:
        return []
    path = [dest]
    while path[-1] != source:
        path.append(prev[path[-1]])
    return path[::-1]


# --------------------------------------------------------------------------- distance vector


@dataclass
class DistanceVectorNetwork:
    """Synchronous distance-vector routing: in each round every router sends its vector to its
    neighbours, then every router recomputes its table from the vectors it just received."""

    topo: Topology
    split_horizon: bool = False
    poison_reverse: bool = False
    tables: dict[str, dict[str, tuple[int, str | None]]] = field(default_factory=dict)
    rounds: int = 0

    def __post_init__(self) -> None:
        self.tables = {r: {r: (0, None)} for r in self.topo}

    def _advertisement(self, sender: str, receiver: str) -> dict[str, int]:
        vector: dict[str, int] = {}
        for dest, (cost, hop) in self.tables[sender].items():
            if hop == receiver and dest != sender:
                if self.poison_reverse:
                    vector[dest] = INFINITY  # "I reach it through you, so do not use me"
                    continue
                if self.split_horizon:
                    continue  # say nothing about routes learned from this neighbour
            vector[dest] = cost
        return vector

    def step(self) -> bool:
        """Run one exchange. Returns ``True`` if any table changed."""
        inbox = {r: {n: self._advertisement(n, r) for n in self.topo[r]} for r in self.topo}
        destinations = {d for table in self.tables.values() for d in table}
        new_tables: dict[str, dict[str, tuple[int, str | None]]] = {}
        for router in sorted(self.topo):
            table: dict[str, tuple[int, str | None]] = {router: (0, None)}
            for dest in sorted(destinations - {router}):
                best: tuple[int, str | None] = (INFINITY, None)
                for neighbour, vector in sorted(inbox[router].items()):
                    if dest in vector:
                        cost = min(INFINITY, self.topo[router][neighbour] + vector[dest])
                        if cost < best[0]:
                            best = (cost, neighbour)
                if best[0] < INFINITY or dest in self.tables[router]:
                    table[dest] = best
            new_tables[router] = table
        changed = new_tables != self.tables
        self.tables = new_tables
        self.rounds += 1
        return changed

    def converge(self, max_rounds: int = 100) -> int:
        """Exchange vectors until nothing changes. Returns the number of rounds that changed something."""
        for i in range(max_rounds):
            if not self.step():
                return i
        raise RuntimeError(f"no convergence after {max_rounds} rounds")

    def fail_link(self, a: str, b: str) -> None:
        """Take a link down. Each end immediately marks routes through the other as unreachable."""
        remove_link(self.topo, a, b)
        for here, there in ((a, b), (b, a)):
            for dest, (_, hop) in list(self.tables[here].items()):
                if hop == there:
                    self.tables[here][dest] = (INFINITY, None)

    def route(self, router: str, dest: str) -> tuple[int, str | None]:
        return self.tables[router].get(dest, (INFINITY, None))
