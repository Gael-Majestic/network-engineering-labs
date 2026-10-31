"""Lecture 4, example 2: the same packets, three flow meters, three different datasets.

1. One web connection under the three closing rules of `netsec.flows`: end at the first FIN (as
   CICFlowMeter-V3), end after both FINs, or keep the connection together.
2. The same connection captured on a mirror port that copies every packet twice. Counts and rates
   double, gaps between packets shrink, and de-duplication undoes it.
3. One flow of each class in the CIC-DDoS2019 study, as the feature vectors a classifier receives.

Run:  python lectures/04-intrusion-detection/examples/flow_meter.py
"""

from __future__ import annotations

import random
from dataclasses import replace

from netsec.flows import RULES, Flow, extract_flows, features
from netsec.packets import Packet, dns_lookup, dns_reflection, syn_flood, tcp_session, udp_flood


def describe(flow: Flow) -> str:
    f = features(flow)
    flags = " ".join(p.flags or "-" for p in flow.packets)
    return f"{int(f['Total Fwd Packets'])} fwd + {int(f['Total Backward Packets'])} bwd packets  [{flags}]"


def mirrored(packets: list[Packet]) -> list[Packet]:
    """A SPAN port that sees each packet on its way in and again on its way out."""
    return sorted(packets + [replace(p, ts=p.ts + 2e-6) for p in packets], key=lambda p: p.ts)


def main() -> None:
    rng = random.Random(9)
    connection = tcp_session(rng, "10.0.0.5", "192.0.2.80", 443, start=1.0, request=300, response=4000)

    print(f"1. One HTTPS connection, {len(connection)} packets, under three closing rules")
    counts = {}
    for rule in RULES:
        flows = extract_flows(connection, rule=rule)
        counts[rule] = len(flows)
        print(f"   {rule:<10} -> {len(flows)} flow(s)")
        for flow in flows:
            print(f"                  {describe(flow)}")
    assert counts == {"first_fin": 3, "both_fins": 2, "connection": 1}

    print("\n2. The same connection seen through a mirror port that duplicates every packet")
    (clean,) = extract_flows(connection, rule="connection")
    (doubled,) = extract_flows(mirrored(connection), rule="connection")
    (fixed,) = extract_flows(mirrored(connection), rule="connection", dedup_window=0.001)
    rows = {"clean": features(clean), "mirrored": features(doubled), "de-duplicated": features(fixed)}
    print(f"   {'':<14} {'fwd pkts':>8} {'fwd bytes':>9} {'pkts/s':>8} {'IAT mean (us)':>13}")
    for name, f in rows.items():
        print(
            f"   {name:<14} {f['Total Fwd Packets']:>8.0f} {f['Total Length of Fwd Packets']:>9.0f} "
            f"{f['Flow Packets/s']:>8.0f} {f['Flow IAT Mean']:>13.0f}"
        )
    assert rows["mirrored"]["Total Fwd Packets"] == 2 * rows["clean"]["Total Fwd Packets"]
    assert rows["mirrored"]["Flow IAT Mean"] < rows["clean"]["Flow IAT Mean"] / 1.9
    assert rows["de-duplicated"] == rows["clean"], "removing copies within 1 ms restores the flow exactly"

    print("\n3. One flow per class, as a classifier sees it")
    examples = {
        "benign web": extract_flows(tcp_session(rng, "10.0.0.7", "192.0.2.80", 443, 0.0, 450, 25_000), "connection"),
        "benign DNS": extract_flows(dns_lookup(rng, "10.0.0.7", "10.0.0.53", 0.0)),
        "SYN flood": extract_flows(syn_flood(rng, "192.0.2.80", 80, 0.0, 1, 1000)),
        "UDP flood": extract_flows(udp_flood(rng, "198.51.100.4", "192.0.2.80", 0.0, 1, 400, 1024)),
        "DNS refl.": extract_flows(dns_reflection(rng, ["203.0.113.53"], "192.0.2.80", 0.0, 60)),
    }
    cols = [
        ("Protocol", "proto"),
        ("Total Fwd Packets", "fwd"),
        ("Total Backward Packets", "bwd"),
        ("Fwd Packet Length Mean", "fwd len"),
        ("Bwd Packet Length Mean", "bwd len"),
        ("Flow Duration", "dur (us)"),
        ("Init_Win_bytes_forward", "win fwd"),
        ("Init_Win_bytes_backward", "win bwd"),
    ]
    print("   " + f"{'':<11}" + "".join(f"{short:>10}" for _, short in cols))
    vectors = {}
    for name, flows in examples.items():
        assert len(flows) == 1
        vectors[name] = f = features(flows[0])
        print("   " + f"{name:<11}" + "".join(f"{f[col]:>10.0f}" for col, _ in cols))
    assert vectors["SYN flood"]["Total Backward Packets"] == 0 and vectors["SYN flood"]["Flow Duration"] == 0
    assert vectors["DNS refl."]["Fwd Packet Length Mean"] == 1472 and vectors["DNS refl."]["Fwd Packet Length Std"] == 0
    assert vectors["UDP flood"]["Init_Win_bytes_forward"] == -1, "UDP carries no TCP window"
    assert vectors["benign web"]["Total Length of Bwd Packets"] == 25_000


if __name__ == "__main__":
    main()
