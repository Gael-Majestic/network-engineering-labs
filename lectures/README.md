# Networking: eleven lectures every network engineer needs

A course on the foundations of networking, from a single Ethernet frame to troubleshooting a
connection across the internet, then on to the services and architectures that run real
organisations: DHCP, Active Directory, Group Policy, software-defined networking and SD-WAN. Each lecture explains the concepts, then demonstrates them with
**runnable examples**, many built on this repository's `netlabs` package (subnet calculator, VLSM
planner, pcap reader, routing algorithms). Every example asserts what its lecture claims, and CI runs
all of them, so the outputs shown in the lectures are real.

| # | Lecture | You will learn | Examples |
|---|---|---|---|
| 1 | [How data moves](01-how-data-moves/README.md) | TCP/IP layers, encapsulation, Ethernet, switching, ARP, VLANs, spanning tree | build and dissect an Ethernet/IPv4/TCP frame; a learning switch while ARP runs |
| 2 | [IP addressing](02-ip-addressing/README.md) | CIDR, masks, the on-link decision, VLSM, summarisation, private addresses and NAT, IPv6 | subnet decisions, VLSM and summaries; a NAT table and IPv6 addresses |
| 3 | [Routing](03-routing/README.md) | longest prefix match, administrative distance, static and dynamic routing, OSPF, RIP, BGP | longest prefix match; link state rerouting and distance vector counting to infinity |
| 4 | [TCP and UDP](04-tcp-and-udp/README.md) | ports, the handshake and teardown, reliability, flow and congestion control, QUIC | following connections in a capture; the congestion-window sawtooth and the bandwidth-delay product |
| 5 | [DNS](05-dns/README.md) | hierarchy and delegation, resolvers, record types, TTLs and caching, wire format, DNSSEC | a DNS query and answer byte by byte; a recursive resolver with caching |
| 6 | [Troubleshooting and security](06-troubleshooting-and-security/README.md) | a layered method, ICMP, ping and traceroute, MTU black holes, firewalls, segmentation | traceroute and path MTU discovery; stateless and stateful firewalls |
| 7 | [DHCP](07-dhcp/README.md) | DORA, leases and renewal, reservations, relay agents, options, DHCP snooping, DHCPv6 and SLAAC | a DHCP server with leases, exhaustion and a relay; DISCOVER and OFFER byte by byte |
| 8 | [Active Directory](08-active-directory/README.md) | domains, OUs, distinguished names, LDAP, groups and AGDLP, finding DCs through DNS, Kerberos | a domain as a tree with LDAP searches and nested groups; a Kerberos logon and the attacks it stops |
| 9 | [Group Policy](09-group-policy/README.md) | GPOs in AD and SYSVOL, LSDOU, link order, block inheritance, enforced, security filtering, refresh | the resultant set of policy for three users; why a change has not arrived yet |
| 10 | [Software-defined networking](10-software-defined-networking/README.md) | control and data planes, controllers, OpenFlow flow tables, overlays and VXLAN | a controller programming the lecture 3 campus; VXLAN encapsulation and tenant isolation |
| 11 | [SD-WAN](11-sd-wan/README.md) | transports and overlays, application-aware path selection, SLA classes, topologies, SASE | brownout versus outage on three transports; hub-and-spoke, full-mesh and on-demand tunnels |

The lectures follow the path of a real request: a laptop builds a frame (1), decides whether the
destination is local (2), routers carry the packet across networks (3), TCP makes the conversation
reliable (4), DNS found the address in the first place (5), and when something breaks you find out
where and why (6).

Lectures 7 to 11 zoom out to the network an organisation runs. The laptop gets its address from DHCP
(7), logs on to Active Directory with Kerberos (8) and is configured by Group Policy (9). The data
centre and cloud it reaches are programmed by SDN controllers over VXLAN overlays (10), and its branch
office connects to all of it over SD-WAN (11).

## How to follow the course

```bash
git clone https://github.com/Gael-Majestic/network-engineering-labs.git
cd network-engineering-labs
python -m pip install -e ".[dev]"

# run any example
python lectures/01-how-data-moves/examples/encapsulation.py

# run them all (each one checks its own claims)
python -m pytest tests/test_lectures.py -v
```

For each lecture: read the text, run the examples, then try the exercises, predicting the result
before you run the code. Pair the course with **Wireshark**: every concept here is visible in a packet
capture, and `netlabs sample sample.pcap` writes a small one to start with.

Prerequisites: basic Python and the ability to use a terminal. No prior networking knowledge is
assumed.

## Where to go next

- The deeper walkthroughs in [`docs/`](../docs): subnetting, VLSM, packets and flows, routing.
- Kurose, J. & Ross, K. *Computer Networking: A Top-Down Approach* (Pearson), the standard textbook,
  with free [interactive exercises and Wireshark labs](https://gaia.cs.umass.edu/kurose_ross/index.php).
- The RFCs cited at the end of each lecture, all freely available at <https://www.rfc-editor.org/>.
- Vendor certification material (Cisco CCNA, Juniper JNCIA) for configuration practice on real
  equipment.
