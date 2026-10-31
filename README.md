# Network Engineering Labs

[![CI](https://github.com/Gael-Majestic/network-engineering-labs/actions/workflows/ci.yml/badge.svg)](https://github.com/Gael-Majestic/network-engineering-labs/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)

Core networking mechanisms implemented from first principles in plain Python, with no
third-party runtime dependencies: IPv4 subnetting and VLSM, route summarisation, a pcap reader,
a bidirectional flow builder, and link-state and distance-vector routing. Each lab follows the
relevant RFC or format specification, and the tests check the results against the Python
standard library or against hand-worked textbook cases.

| Lab | What it shows | Standard | Guide |
|---|---|---|---|
| Subnetting | masks, wildcards, /31 and /32, splitting and summarising networks | RFC 950, RFC 4632, RFC 3021 | [01](docs/01-subnetting.md) |
| VLSM | carving a block into right-sized, aligned subnets | RFC 4632 | [02](docs/02-vlsm.md) |
| Packets | reading pcap files; Ethernet, 802.1Q, IPv4, IPv6, TCP, UDP; the Internet checksum | pcap-savefile(5), RFC 791, RFC 8200, RFC 9293, RFC 768, RFC 1071 | [03](docs/03-packets-and-flows.md) |
| Flows | grouping packets into connections, and why the end of a flow matters | RFC 9293 | [03](docs/03-packets-and-flows.md) |
| Routing | Dijkstra (OSPF's algorithm) and Bellman-Ford (RIP's), count to infinity, split horizon | RFC 2328, RFC 2453 | [04](docs/04-routing.md) |

## Course: eleven lectures every network engineer needs

[`lectures/`](lectures/README.md) is a course on the foundations of networking (1-6) and the
services and architectures organisations run on them (7-11). Each lecture
explains the concepts and demonstrates them with runnable examples, many built on `netlabs`; every
example asserts what its lecture claims and runs in CI.

| # | Lecture | Examples |
|---|---|---|
| 1 | [How data moves: layers, Ethernet, ARP, switching](lectures/01-how-data-moves/README.md) | dissecting a frame; a learning switch with ARP |
| 2 | [IP addressing: subnetting, NAT, IPv6](lectures/02-ip-addressing/README.md) | the on-link decision, VLSM, summaries; NAT and IPv6 addresses |
| 3 | [Routing](lectures/03-routing/README.md) | longest prefix match; link state vs distance vector |
| 4 | [TCP and UDP](lectures/04-tcp-and-udp/README.md) | connections in a capture; congestion control and window size |
| 5 | [DNS](lectures/05-dns/README.md) | the wire format; a caching recursive resolver |
| 6 | [Troubleshooting and security](lectures/06-troubleshooting-and-security/README.md) | traceroute and path MTU discovery; stateless vs stateful firewalls |
| 7 | [DHCP](lectures/07-dhcp/README.md) | leases, exhaustion and relays; a DISCOVER byte by byte |
| 8 | [Active Directory](lectures/08-active-directory/README.md) | LDAP searches and nested groups; a Kerberos logon |
| 9 | [Group Policy](lectures/09-group-policy/README.md) | the resultant set of policy; refresh and replication timing |
| 10 | [Software-defined networking](lectures/10-software-defined-networking/README.md) | an OpenFlow-style controller; VXLAN overlays |
| 11 | [SD-WAN](lectures/11-sd-wan/README.md) | SLA-based path selection through a brownout; overlay topologies |

## Course: network security and intrusion detection

[`network-security/`](network-security/README.md) continues the networking course with five lectures
on security, written for my master's study on differentially private synthetic traffic for
machine-learning intrusion detection. It is a self-contained package (`netsec`: a packet model,
traffic generators and a flow meter) with its own tests and CI job.

| # | Lecture | Examples |
|---|---|---|
| 1 | [Security foundations](network-security/lectures/01-security-foundations/README.md) | hash, HMAC and replay; Diffie-Hellman and a man in the middle |
| 2 | [Network attacks](network-security/lectures/02-network-attacks/README.md) | a SYN flood and SYN cookies; DNS amplification and BCP 38 |
| 3 | [Network defences](network-security/lectures/03-network-defences/README.md) | rate limiting against spoofed floods; lateral movement and segmentation |
| 4 | [Intrusion detection systems](network-security/lectures/04-intrusion-detection/README.md) (the longest, with how my research fits) | signatures and evasion; three flow meters; CUSUM; an ML detector on two days; base rates; insertion |
| 5 | [Monitoring, response and sharing data](network-security/lectures/05-monitoring-and-sharing-data/README.md) | alert correlation; why anonymised traces leak |

## Quick start

```bash
git clone https://github.com/Gael-Majestic/network-engineering-labs.git
cd network-engineering-labs
python -m pip install -e ".[dev]"
python -m pytest            # 55 tests, including every lecture example
mypy                        # strict type check of src/
netlabs --help
```

## Examples

**Subnet calculator**

```text
$ netlabs subnet 192.168.10.77/26
      network: 192.168.10.64/26
         mask: 255.255.255.192
     wildcard: 0.0.0.63
    broadcast: 192.168.10.127
   first host: 192.168.10.65
    last host: 192.168.10.126
    addresses: 64
 usable hosts: 62
  binary mask: 11111111.11111111.11111111.11000000
```

**VLSM plan for a small campus**

```text
$ netlabs vlsm 10.20.0.0/22 --need Staff=300 Students=200 Servers=50 Printers=20 WAN-1=2 WAN-2=2
segment   needs  subnet          mask             usable  spare
--------  -----  --------------  ---------------  ------  -----
Staff     300    10.20.0.0/23    255.255.254.0    510     210
Students  200    10.20.2.0/24    255.255.255.0    254     54
Servers   50     10.20.3.0/26    255.255.255.192  62      12
Printers  20     10.20.3.64/27   255.255.255.224  30      10
WAN-1     2      10.20.3.96/30   255.255.255.252  2       0
WAN-2     2      10.20.3.100/30  255.255.255.252  2       0

85% of 10.20.0.0/22 allocated
```

**Route summarisation**

```text
$ netlabs summarize 172.16.0.0/24 172.16.1.0/24 172.16.2.0/24 172.16.3.0/24 10.0.0.0/25 10.0.0.128/25
10.0.0.0/24
172.16.0.0/22
```

**Counting to infinity, and the fix**

```text
$ netlabs distvec examples/line.json --fail B-C
converged in 2 rounds
link B-C failed: re-converged in 14 rounds

$ netlabs distvec examples/line.json --fail B-C --split-horizon
converged in 2 rounds
link B-C failed: re-converged in 1 round
```

**Flows from a capture**

```text
$ netlabs sample sample.pcap && netlabs flows sample.pcap
13 frames read, 13 TCP/UDP packets, 4 flows
source           destination       proto  fwd  bwd  duration  ended by
---------------  ----------------  -----  ---  ---  --------  --------
10.0.0.10:50000  192.0.2.80:80     tcp    5    3    0.041     fin
10.0.0.10:50000  192.0.2.80:80     tcp    1    1    0.010     rst
10.0.0.10:50001  192.0.2.80:80     tcp    1    0    0.000     timeout
10.0.0.10:53000  198.51.100.53:53  udp    1    1    0.020     timeout
```

Add `-o flows.csv` to export 28 columns per flow (packet and byte counts per direction,
size and inter-arrival statistics, rates, TCP flag counts, initial windows, and how the flow ended).

## Design notes

- **From first principles, checked against references.** Address arithmetic is written with
  integers and bit masks, and 5,000 random networks are checked against Python's
  [`ipaddress`](https://docs.python.org/3/library/ipaddress.html) module. Route summarisation is
  checked against `ipaddress.collapse_addresses`.
- **Flow boundaries follow TCP, not convenience.** A connection ends on RST or when both sides
  have sent FIN; trailing ACKs stay with their connection, and only a new SYN opens a new flow on
  the same ports. One-packet flows (a lone SYN, a single DNS query) are kept. Flow meters that end
  a flow at the first FIN split connections into spurious records, a problem documented in a
  widely used intrusion-detection dataset (Engelen, Rimmer & Joosen, 2021).
- **Nothing disappears silently.** The pcap reader counts every frame it skips and why
  (non-first IP fragment, unsupported protocol, truncated header).
- **Deterministic routing.** Ties in Dijkstra are broken by router name, so forwarding tables are
  reproducible; a test checks that link-state and distance-vector routing agree on every cost.
- **Safe sample data.** The sample capture is generated, uses the documentation address ranges of
  RFC 5737, and contains no real traffic.

## Layout

```text
src/netlabs/
  subnet.py    IPv4 parsing, masks, subnetting, summarisation
  vlsm.py      VLSM planner
  pcap.py      pcap reader/writer, packet parsing, Internet checksum
  flows.py     bidirectional flow table and features
  routing.py   Dijkstra forwarding tables; distance-vector simulator
  sample.py    synthetic sample capture
  cli.py       the `netlabs` command
docs/          lab guides with exercises
lectures/      the eleven-lecture course, with runnable examples
network-security/  the five-lecture security course (package netsec, own tests)
examples/      topologies used by the routing labs
tests/         pytest suite (run in CI on Python 3.11-3.14)
```

## References

Official specifications used in this repository:

- RFC 791, *Internet Protocol*: <https://www.rfc-editor.org/rfc/rfc791>
- RFC 950, *Internet Standard Subnetting Procedure*: <https://www.rfc-editor.org/rfc/rfc950>
- RFC 4632, *Classless Inter-domain Routing (CIDR)*: <https://www.rfc-editor.org/rfc/rfc4632>
- RFC 3021, *Using 31-Bit Prefixes on IPv4 Point-to-Point Links*: <https://www.rfc-editor.org/rfc/rfc3021>
- RFC 1071, *Computing the Internet Checksum*: <https://www.rfc-editor.org/rfc/rfc1071>
- RFC 8200, *Internet Protocol, Version 6 (IPv6) Specification*: <https://www.rfc-editor.org/rfc/rfc8200>
- RFC 9293, *Transmission Control Protocol (TCP)*: <https://www.rfc-editor.org/rfc/rfc9293>
- RFC 768, *User Datagram Protocol*: <https://www.rfc-editor.org/rfc/rfc768>
- RFC 2328, *OSPF Version 2*: <https://www.rfc-editor.org/rfc/rfc2328>
- RFC 2453, *RIP Version 2*: <https://www.rfc-editor.org/rfc/rfc2453>
- RFC 5737, *IPv4 Address Blocks Reserved for Documentation*: <https://www.rfc-editor.org/rfc/rfc5737>
- *pcap-savefile(5)*, the libpcap file format: <https://www.tcpdump.org/manpages/pcap-savefile.5.html>
- *Link-layer header types*: <https://www.tcpdump.org/linktypes.html>
- Python documentation, [`ipaddress`](https://docs.python.org/3/library/ipaddress.html),
  [`struct`](https://docs.python.org/3/library/struct.html), [`heapq`](https://docs.python.org/3/library/heapq.html)

Also cited: Engelen, G., Rimmer, V. & Joosen, W. 2021. Troubleshooting an intrusion detection
dataset: the CICIDS2017 case study. *IEEE Security and Privacy Workshops (SPW)*: 7–12.
<https://doi.org/10.1109/SPW53761.2021.00009>

## How this was built

Written with the help of Claude Code (Anthropic's AI coding assistant). I reviewed the code, ran
the tests and the examples, and can explain each design choice.

## Licence

[MIT](LICENSE) © 2026 Kalala Gaël Kapia
