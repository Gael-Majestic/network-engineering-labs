"""Command-line interface: ``netlabs <command> ...``. Run ``netlabs --help`` for the list."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from . import __version__
from .flows import build_flows, write_csv
from .pcap import ReadStats, read_pcap
from .routing import DistanceVectorNetwork, forwarding_table, load_topology
from .sample import write_sample_capture
from .subnet import Subnet, summarize
from .vlsm import plan, utilisation


def _table(rows: Sequence[Sequence[object]], header: Sequence[str]) -> str:
    widths = [max(len(str(x)) for x in col) for col in zip(header, *rows, strict=True)]
    line = "  ".join(f"{{:<{w}}}" for w in widths)
    out = [line.format(*header), line.format(*("-" * w for w in widths))]
    out += [line.format(*map(str, r)) for r in rows]
    return "\n".join(row.rstrip() for row in out)


def _rounds(n: int) -> str:
    return f"{n} round" + ("" if n == 1 else "s")


def cmd_subnet(args: argparse.Namespace) -> int:
    net = Subnet.parse(args.network, strict=False)
    for name, value in net.describe().items():
        print(f"{name:>13}: {value}")
    if args.split:
        print(f"\nSplit into /{args.split}:")
        for sub in net.subnets(args.split):
            print(f"  {sub}")
    return 0


def cmd_vlsm(args: argparse.Namespace) -> int:
    base = Subnet.parse(args.block)
    needs = {}
    for item in args.need:
        name, _, hosts = item.partition("=")
        needs[name] = int(hosts)
    allocations = plan(base, needs, point_to_point=args.p2p)
    rows = [
        [
            a.name,
            a.hosts_needed,
            str(a.subnet),
            Subnet(a.subnet.network, a.subnet.prefix).describe()["mask"],
            a.subnet.usable_hosts,
            a.spare,
        ]
        for a in allocations
    ]
    print(_table(rows, ["segment", "needs", "subnet", "mask", "usable", "spare"]))
    print(f"\n{utilisation(allocations, base):.0%} of {base} allocated")
    return 0


def cmd_summarize(args: argparse.Namespace) -> int:
    for net in summarize(Subnet.parse(n) for n in args.networks):
        print(net)
    return 0


def cmd_linkstate(args: argparse.Namespace) -> int:
    topo = load_topology(args.topology)
    routers = [args.router] if args.router else sorted(topo)
    for router in routers:
        print(f"\nForwarding table of {router}")
        rows = [[d, hop, cost] for d, (hop, cost) in forwarding_table(topo, router).items()]
        print(_table(rows, ["destination", "next hop", "cost"]))
    return 0


def cmd_distvec(args: argparse.Namespace) -> int:
    net = DistanceVectorNetwork(load_topology(args.topology), args.split_horizon, args.poison_reverse)
    print(f"converged in {_rounds(net.converge())}")
    if args.fail:
        a, b = args.fail.split("-")
        net.fail_link(a, b)
        rounds = net.converge()
        print(f"link {a}-{b} failed: re-converged in {_rounds(rounds)}")
    for router in sorted(net.tables):
        rows = [[d, "unreachable" if c >= 16 else c, h or "-"] for d, (c, h) in sorted(net.tables[router].items())]
        print(f"\n{router}\n" + _table(rows, ["destination", "metric", "next hop"]))
    return 0


def cmd_flows(args: argparse.Namespace) -> int:
    stats = ReadStats()
    flows = build_flows(read_pcap(args.pcap, stats), args.active_timeout, args.idle_timeout)
    print(f"{stats.frames} frames read, {stats.parsed} TCP/UDP packets, {len(flows)} flows")
    for reason, count in sorted(stats.skipped.items()):
        print(f"  skipped {count} ({reason})")
    if args.output:
        write_csv(flows, args.output)
        print(f"wrote {args.output}")
    else:
        rows = [
            [
                f"{f.key[0]}:{f.key[1]}",
                f"{f.key[2]}:{f.key[3]}",
                f.features()["proto"],
                f.fwd_packets,
                f.bwd_packets,
                f"{f.last - f.start:.3f}",
                f.features()["closed_by"],
            ]
            for f in flows
        ]
        print(_table(rows, ["source", "destination", "proto", "fwd", "bwd", "duration", "ended by"]))
    return 0


def cmd_sample(args: argparse.Namespace) -> int:
    count = write_sample_capture(Path(args.output))
    print(f"wrote {count} frames to {args.output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netlabs", description="Network engineering labs")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("subnet", help="describe an IPv4 network")
    p.add_argument("network", help="e.g. 192.168.10.77/26 or '10.0.0.0 255.255.252.0'")
    p.add_argument("--split", type=int, help="also list the subnets of this prefix length")
    p.set_defaults(func=cmd_subnet)

    p = sub.add_parser("vlsm", help="plan variable-length subnets inside a block")
    p.add_argument("block", help="address block, e.g. 10.20.0.0/22")
    p.add_argument("--need", nargs="+", required=True, metavar="NAME=HOSTS")
    p.add_argument("--p2p", action="store_true", help="use /31 for two-host links (RFC 3021)")
    p.set_defaults(func=cmd_vlsm)

    p = sub.add_parser("summarize", help="aggregate networks into the fewest prefixes")
    p.add_argument("networks", nargs="+")
    p.set_defaults(func=cmd_summarize)

    p = sub.add_parser("linkstate", help="link-state (Dijkstra) forwarding tables")
    p.add_argument("topology", help="JSON file with a 'links' list")
    p.add_argument("--router")
    p.set_defaults(func=cmd_linkstate)

    p = sub.add_parser("distvec", help="distance-vector routing, with an optional link failure")
    p.add_argument("topology")
    p.add_argument("--fail", metavar="A-B")
    p.add_argument("--split-horizon", action="store_true")
    p.add_argument("--poison-reverse", action="store_true")
    p.set_defaults(func=cmd_distvec)

    p = sub.add_parser("flows", help="build bidirectional flows from a pcap file")
    p.add_argument("pcap")
    p.add_argument("-o", "--output", help="write features to this CSV file")
    p.add_argument("--active-timeout", type=float, default=120.0)
    p.add_argument("--idle-timeout", type=float, default=60.0)
    p.set_defaults(func=cmd_flows)

    p = sub.add_parser("sample", help="write a small synthetic capture to try the flow builder")
    p.add_argument("output")
    p.set_defaults(func=cmd_sample)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handler: Callable[[argparse.Namespace], int] = args.func
    try:
        return handler(args)
    except (ValueError, KeyError, FileNotFoundError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
