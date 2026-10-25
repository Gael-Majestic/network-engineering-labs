"""Lecture 10, example 1: a software-defined network with a central controller.

The campus from lecture 3 (examples/campus.json), with its five routers replaced by OpenFlow-style
switches S1-S5. The switches have no routing protocol: they only match packets against a flow
table. A controller holds the whole topology and programs the tables:

1. reactive flow setup: the first packet of h1 -> server misses the table and is sent to the
   controller (packet-in); the controller computes the path (Dijkstra, from netlabs) and installs a
   flow entry on every switch on it (flow-mod). The second packet never reaches the controller;
2. policy: guest -> server is forbidden. The controller installs that rule PROACTIVELY, before any
   traffic, as a high-priority drop entry at the guest's switch. (Installed reactively it would come
   too late: the guest's packets would match the destination-only entry already on S2 for h1.)
3. failure: when the S3-S4 link goes down, the switches report it (port-status), and the controller
   recomputes and reprograms the path itself. No switch ran an algorithm.

Run:  python lectures/10-software-defined-networking/examples/sdn_controller.py
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from netlabs.routing import Topology, load_topology, remove_link, shortest_path

EXAMPLES = Path(__file__).resolve().parents[3] / "examples"


@dataclass
class FlowEntry:
    priority: int
    match: dict[str, str]  # field -> value; fields not listed are wildcards
    action: str  # "output:S2", "deliver" (to the local host port) or "drop"
    packets: int = 0

    def matches(self, packet: dict[str, str]) -> bool:
        return all(packet.get(key) == value for key, value in self.match.items())


@dataclass
class Switch:
    name: str
    table: list[FlowEntry] = field(default_factory=list)

    def lookup(self, packet: dict[str, str]) -> FlowEntry | None:
        """The highest-priority matching entry, as in an OpenFlow flow table (None = table miss)."""
        return max((e for e in self.table if e.matches(packet)), key=lambda e: e.priority, default=None)


class Controller:
    def __init__(self, topo: Topology, hosts: dict[str, str], deny: set[tuple[str, str]]) -> None:
        self.topo = topo  # the global view no single router has
        self.hosts = hosts  # host IP -> the switch it is attached to
        self.switches = {name: Switch(name) for name in topo}
        self.ingresses: dict[str, set[str]] = {}  # destination -> switches we programmed a path from
        self.packet_ins = self.flow_mods = 0
        for src, dst in sorted(deny):  # policy first, proactively, at the source's edge switch
            self.flow_mod(hosts[src], FlowEntry(200, {"src": src, "dst": dst}, "drop"))

    def flow_mod(self, switch: str, entry: FlowEntry) -> None:
        table = self.switches[switch].table
        table[:] = [e for e in table if e.match != entry.match] + [entry]  # replace an entry with the same match
        self.flow_mods += 1

    def packet_in(self, switch: str, packet: dict[str, str]) -> None:
        self.packet_ins += 1
        self.ingresses.setdefault(packet["dst"], set()).add(switch)
        self.install_path(switch, packet["dst"])

    def install_path(self, ingress: str, dst: str) -> None:
        path = shortest_path(self.topo, ingress, self.hosts[dst])
        for here, there in zip(path, path[1:], strict=False):
            self.flow_mod(here, FlowEntry(100, {"dst": dst}, f"output:{there}"))
        self.flow_mod(path[-1], FlowEntry(100, {"dst": dst}, "deliver"))

    def port_status_down(self, a: str, b: str) -> None:
        """Both switches report the dead link; the controller updates its map and reprograms every path."""
        remove_link(self.topo, a, b)
        for dst, ingresses in self.ingresses.items():
            for switch in self.switches.values():  # delete the old entries for this destination
                switch.table[:] = [e for e in switch.table if e.match != {"dst": dst}]
            for ingress in sorted(ingresses):
                self.install_path(ingress, dst)


def send(controller: Controller, ingress: str, packet: dict[str, str]) -> tuple[list[str], str]:
    """Forward a packet hop by hop using only the flow tables; ask the controller on a table miss."""
    hops, here = [], ingress
    while len(hops) < 16:
        hops.append(here)
        entry = controller.switches[here].lookup(packet)
        if entry is None:
            controller.packet_in(here, packet)  # table miss -> packet-in; the controller answers with flow-mods
            entry = controller.switches[here].lookup(packet)
            assert entry is not None
        entry.packets += 1
        if entry.action in ("deliver", "drop"):
            return hops, entry.action
        here = entry.action.split(":")[1]
    raise RuntimeError("forwarding loop")


def report(controller: Controller, label: str, ingress: str, packet: dict[str, str]) -> tuple[list[str], str]:
    before = controller.packet_ins
    hops, outcome = send(controller, ingress, packet)
    asked = "asked the controller" if controller.packet_ins > before else "no controller involved"
    print(f"  {label:<26} {' -> '.join(hops):<26} {outcome:<8} ({asked})")
    return hops, outcome


def main() -> None:
    campus = load_topology(EXAMPLES / "campus.json")
    topo = {a.replace("R", "S"): {b.replace("R", "S"): c for b, c in nbrs.items()} for a, nbrs in campus.items()}
    h1, guest, server = "10.0.1.10", "10.0.9.20", "10.0.4.10"
    controller = Controller(topo, hosts={h1: "S1", guest: "S2", server: "S4"}, deny={(guest, server)})

    print(f"0. Proactive policy: {controller.flow_mods} drop entry installed on S2 before any traffic")
    print("\n1. Reactive flow setup: h1 (on S1) -> server (on S4)")
    flow_mods_before = controller.flow_mods
    first, _ = report(controller, "first packet", "S1", {"src": h1, "dst": server})
    second, _ = report(controller, "second packet", "S1", {"src": h1, "dst": server})
    print(
        f"   the controller sent {controller.flow_mods - flow_mods_before} flow-mods; the slow S1-S4 link (cost 10) is avoided"
    )

    print("\n2. The guest (on S2) tries the server; S2 already has h1's entry for that destination")
    _, blocked = report(controller, "guest, first packet", "S2", {"src": guest, "dst": server})
    _, blocked_again = report(controller, "guest, second packet", "S2", {"src": guest, "dst": server})

    print("\n3. The S3-S4 link fails; the controller reprograms the path")
    flow_mods_before = controller.flow_mods
    controller.port_status_down("S3", "S4")
    rerouted, delivered = report(controller, "h1 -> server", "S1", {"src": h1, "dst": server})
    print(f"   {controller.flow_mods - flow_mods_before} flow-mods; the switches computed nothing")

    print("\nFlow tables (like `ovs-ofctl dump-flows`):")
    for switch in sorted(controller.switches.values(), key=lambda s: s.name):
        for e in sorted(switch.table, key=lambda e: -e.priority):
            match = ",".join(f"{k}={v}" for k, v in e.match.items())
            print(f"  {switch.name}  priority={e.priority} {match:<34} actions={e.action:<10} n_packets={e.packets}")

    # The claims of the lecture, checked:
    assert first == second == ["S1", "S2", "S3", "S4"], "the controller's Dijkstra avoids the cost-10 link"
    assert controller.packet_ins == 1, "only h1's first packet needed the controller"
    assert blocked == blocked_again == "drop", "the priority-200 drop beats the priority-100 forwarding entry"
    assert rerouted == ["S1", "S2", "S3", "S5", "S4"] and delivered == "deliver", "cost 8 beats the direct link (10)"


if __name__ == "__main__":
    main()
