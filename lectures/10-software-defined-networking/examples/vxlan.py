"""Lecture 10, example 2: VXLAN, the overlay under most data centre and cloud networks (RFC 7348).

Two tenants run virtual machines on two hypervisors. Both tenants use the same addresses
(10.0.0.5 -> 10.0.0.6), which a normal network could not tell apart. Each hypervisor runs a VTEP
(VXLAN tunnel end point) that wraps every tenant Ethernet frame in UDP/IP between the hypervisors:

    outer Ethernet | outer IPv4 (VTEP -> VTEP) | UDP (dst 4789) | VXLAN (VNI) | the tenant's frame

We show:
1. the 8-byte VXLAN header and its 24-bit VNI (16 million segments instead of 4094 VLANs);
2. the 50-byte overhead and what it does to the MTU;
3. isolation: the receiving VTEP delivers by VNI, so tenant A's frame never reaches tenant B;
4. entropy: the outer UDP source port is a hash of the inner flow, so the underlay's ECMP spreads
   different flows over different paths.

Run:  python lectures/10-software-defined-networking/examples/vxlan.py
"""

from __future__ import annotations

import struct
import tempfile
import zlib
from pathlib import Path

from netlabs.pcap import PROTO_TCP, PROTO_UDP, build_frame, read_pcap, write_pcap

VXLAN_PORT = 4789
VXLAN_FLAGS = 0x08  # the "I" flag: the VNI field is valid


def vxlan_header(vni: int) -> bytes:
    return struct.pack("!II", VXLAN_FLAGS << 24, vni << 8)  # flags + 24 reserved bits, VNI + 8 reserved bits


def source_port(inner: bytes) -> int:
    """A hash of the inner headers mapped into the dynamic range 49152-65535 (RFC 7348, section 5)."""
    return 49152 + zlib.crc32(inner[14:54]) % 16384  # inner IP + TCP headers


def encapsulate(vtep_src: str, vtep_dst: str, vni: int, inner: bytes) -> bytes:
    return build_frame(vtep_src, vtep_dst, source_port(inner), VXLAN_PORT, proto=PROTO_UDP,
                       payload=vxlan_header(vni) + inner)  # fmt: skip


def decapsulate(outer: bytes) -> tuple[int, bytes]:
    vxlan = outer[14 + 20 + 8 :]  # skip the outer Ethernet, IPv4 and UDP headers
    flags, vni_field = struct.unpack("!II", vxlan[:8])
    assert flags >> 24 == VXLAN_FLAGS
    return vni_field >> 8, vxlan[8:]


def main() -> None:
    vtep1, vtep2 = "192.0.2.1", "192.0.2.2"  # the hypervisors' underlay addresses
    tenants = {5001: "tenant A", 5002: "tenant B"}
    vms_on_hv2 = {(5001, "10.0.0.6"): "A-web", (5002, "10.0.0.6"): "B-db"}  # (VNI, inner IP) -> VM

    full = build_frame("10.0.0.5", "10.0.0.6", 40000, 443, proto=PROTO_TCP, payload=b"x" * 1460)
    outer = encapsulate(vtep1, vtep2, 5001, full)
    inner_ip = len(full) - 14
    outer_ip = len(outer) - 14
    print("1. The VXLAN header for VNI 5001:", vxlan_header(5001).hex(" "))
    print("\n2. Overhead")
    print(f"   tenant IP packet {inner_ip} bytes  ->  tenant frame {len(full)} bytes")
    print(f"   outer IP packet {outer_ip} bytes = 20 IP + 8 UDP + 8 VXLAN + {len(full)} inner frame")
    print(f"   overhead {len(outer) - len(full)} bytes: the underlay MTU must be at least {outer_ip}")
    print(f"   (or the tenants' MTU must drop to {1500 - (outer_ip - inner_ip)}); data centres use 9000")

    print("\n3. Two tenants, the same addresses, one wire")
    delivered = {}
    for vni, tenant in tenants.items():
        inner = build_frame("10.0.0.5", "10.0.0.6", 40000, 443, proto=PROTO_TCP, payload=tenant.encode())
        got_vni, got_inner = decapsulate(encapsulate(vtep1, vtep2, vni, inner))
        vm = vms_on_hv2[(got_vni, "10.0.0.6")]
        delivered[tenant] = (vm, got_inner[-8:].decode())
        print(f"   {tenant}: 10.0.0.5 -> 10.0.0.6 in VNI {got_vni}  ->  VTEP 2 delivers to VM {vm}")

    print("\n4. Entropy for the underlay's ECMP: four tenant flows, four outer source ports")
    ports = []
    for client_port in (40000, 40001, 40002, 40003):
        inner = build_frame("10.0.0.5", "10.0.0.6", client_port, 443, proto=PROTO_TCP)
        ports.append(source_port(inner))
        print(f"   inner 10.0.0.5:{client_port} -> 10.0.0.6:443   outer UDP {ports[-1]} -> {VXLAN_PORT}")

    with tempfile.TemporaryDirectory() as tmp:
        capture = Path(tmp) / "vxlan.pcap"
        write_pcap(capture, [(0.0, outer)])
        packet = next(read_pcap(capture))
    print(f"\nA capture on the underlay shows UDP {packet.src} -> {packet.dst}:{packet.dport};")
    print("Wireshark decodes port 4789 as VXLAN and shows the tenant's frame inside.")

    # The claims of the lecture, checked:
    assert vxlan_header(5001) == bytes([0x08, 0, 0, 0, 0x00, 0x13, 0x89, 0])  # 5001 = 0x001389
    assert len(outer) - len(full) == 50 and outer_ip == 1550, "VXLAN over IPv4 adds 50 bytes"
    assert delivered == {"tenant A": ("A-web", "tenant A"), "tenant B": ("B-db", "tenant B")}, "isolation by VNI"
    assert len(set(ports)) == 4 and all(49152 <= p <= 65535 for p in ports)
    assert (packet.src, packet.dst, packet.dport) == (vtep1, vtep2, VXLAN_PORT)


if __name__ == "__main__":
    main()
