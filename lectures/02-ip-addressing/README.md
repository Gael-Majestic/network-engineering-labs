# Lecture 2 · IP addressing: subnetting, CIDR, NAT and IPv6

## Learning goals

By the end of this lecture you can:

1. read an IPv4 address with a prefix (CIDR) and compute its network, broadcast and host range;
2. explain how a host uses its mask to decide between **direct delivery** and the **default
   gateway**;
3. plan an address block with **VLSM** and **summarise** routes;
4. explain **private addresses** and **NAT**, and why NAT blocks inbound connections;
5. read and write **IPv6** addresses and explain how hosts configure them.

## 1. IPv4 addresses and prefixes

An IPv4 address is 32 bits, written as four decimal octets: `192.168.10.77`. It has two parts: the
**network** bits (shared by every host on the subnet) and the **host** bits. The **prefix length**
says how many leading bits are network bits: `192.168.10.77/26` means 26 network bits and 6 host
bits. The same information as a **subnet mask** is `255.255.255.192` (26 ones then 6 zeros).

| From a /26 | How | 192.168.10.77/26 |
|---|---|---|
| Network address | address AND mask (host bits all 0) | 192.168.10.64 |
| Broadcast address | host bits all 1 | 192.168.10.127 |
| Usable hosts | 2^host bits − 2 | 62 (.65 to .126) |
| Wildcard mask (ACLs, OSPF) | NOT mask | 0.0.0.63 |

Before 1993 addresses came in fixed **classes** (A = /8, B = /16, C = /24), which wasted enormous
blocks. **CIDR** (Classless Inter-Domain Routing, RFC 4632) allows any prefix length, and it is how
every network is described today. Special cases: a /31 can be used for point-to-point links with
two hosts and no broadcast (RFC 3021); a /32 is a single host (loopbacks).

## 2. On-link or via the gateway?

For every packet, a host ANDs the destination with its own mask and compares the result with its
own network address. Equal: the destination is **on-link**, ARP for it and deliver directly
(lecture 1). Different: send the frame to the **default gateway**. A wrong mask therefore breaks
connectivity in subtle ways: too long, and local hosts are sent to the router; too short, and remote
hosts are ARPed for in vain.

### Example 1: subnet decisions, VLSM and summarisation

[`examples/subnet_decisions.py`](examples/subnet_decisions.py) (cross-checked against Python's
`ipaddress` module):

```console
   destination      same subnet?  frame goes to
   192.168.10.100   yes           192.168.10.100
   192.168.10.130   no            192.168.10.65
   8.8.8.8          no            192.168.10.65

2. VLSM plan for 10.20.0.0/22
   Staff        300 hosts -> 10.20.0.0/23      510 usable
   Students     200 hosts -> 10.20.2.0/24      254 usable
   Servers       50 hosts -> 10.20.3.0/26       62 usable
   Link-R1-R2     2 hosts -> 10.20.3.64/31       2 usable

3. Route summarisation
   172.16.4.0/24, 172.16.5.0/24, 172.16.6.0/24, 172.16.7.0/24  ->  172.16.4.0/22
```

`192.168.10.130` *looks* close to `.77` but belongs to the next /26: humans compare digits, hosts
compare bits.

## 3. Planning: VLSM and summarisation

**VLSM** (variable-length subnet masks) gives each subnet the smallest prefix that holds its hosts,
allocating the largest first so that every block stays aligned to its size. The repository's
[`docs/02-vlsm.md`](../../docs/02-vlsm.md) walks through the algorithm.

**Summarisation** (aggregation) advertises one route for many contiguous subnets, provided they
are aligned: 172.16.4.0/24 to 172.16.7.0/24 share their first 22 bits, so `172.16.4.0/22` covers
exactly them. Summaries keep routing tables small and hide flapping subnets from the rest of the
network. Plan addresses hierarchically (one block per site) so that summarisation is possible.

## 4. Private addresses and NAT

The 4.3 billion IPv4 addresses ran out (IANA's last blocks were handed out in 2011). Two measures
stretched them:

- **Private addresses** (RFC 1918): `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` can be used by
  anyone internally and are never routed on the internet. (Also `100.64.0.0/10` for carrier-grade
  NAT, and `169.254.0.0/16` link-local when DHCP fails.)
- **NAT / PAT** (RFC 3022): the router rewrites the private source address (and port) of outgoing
  packets to its public address and keeps a translation table, so that replies can be translated
  back.

### Example 2: NAT and IPv6

[`examples/nat_and_ipv6.py`](examples/nat_and_ipv6.py)

```console
   inside source         ->  outside source        destination
   192.168.1.10:51000  ->  196.21.45.10:40000  142.250.74.4:443
   192.168.1.11:51000  ->  196.21.45.10:40001  142.250.74.4:443
   192.168.1.12:60123  ->  196.21.45.10:40002  1.1.1.1:53
   reply arriving at 196.21.45.10:40001 -> forwarded to 192.168.1.11:51000
   unsolicited packet to 196.21.45.10:8080 -> no mapping, dropped
```

NAT breaks the end-to-end model: a server behind NAT is reachable only through an explicit
**port forward**, peer-to-peer applications need tricks (STUN, TURN), and logging must record ports
as well as addresses. NAT is *not* a firewall, even though dropping unmatched inbound packets looks
like one.

## 5. IPv6

IPv6 (RFC 8200) uses **128-bit** addresses written as eight groups of four hex digits. Text rules
(RFC 5952): drop leading zeros in each group and replace the longest run of zero groups with `::`
(once). `2001:0db8:0000:0000:0000:ff00:0042:8329` is `2001:db8::ff00:42:8329`.

- **Prefixes:** an ISP typically gives a site a /48 or /56; every LAN is a **/64** (65,536 LANs in a
  /48). The lower 64 bits are the **interface identifier**.
- **Address types:** global unicast (`2000::/3`), **link-local** (`fe80::/10`, on every interface,
  used by routing protocols and Neighbor Discovery), unique local (`fc00::/7`, like private IPv4),
  multicast (`ff00::/8`; there is **no broadcast** in IPv6).
- **Configuration:** hosts learn the prefix from router advertisements and build their own address
  (**SLAAC**, RFC 4862), either from the MAC address (modified EUI-64, shown in the example) or,
  usually today, from random or stable private identifiers for privacy (RFC 8981, RFC 7217).
  DHCPv6 is also available.
- **No NAT needed:** every device can have a global address; a stateful firewall (lecture 6)
  provides the protection people mistakenly attribute to NAT.

Most networks run **dual stack** (IPv4 and IPv6 side by side) during the long transition.

## Key takeaways

- A prefix splits an address into network and host bits; AND with the mask gives the network.
- The mask drives the most frequent decision a host makes: on-link, or via the gateway.
- VLSM allocates largest-first, aligned blocks; aligned contiguous blocks summarise into one route.
- NAT lets many private hosts share one public address but blocks unsolicited inbound traffic.
- IPv6: 128 bits, /64 per LAN, link-local everywhere, SLAAC, no broadcast and no need for NAT.

## Exercises

1. Without a calculator: network, broadcast and host range of `10.4.77.200/21`. Check with
   `netlabs subnet 10.4.77.200/21`.
2. A host is misconfigured as `192.168.10.77/24` while its neighbours use /26. Which destinations
   from example 1 does it now handle wrongly, and what does the user see?
3. Add a 120-host "Guests" network to the VLSM plan. Does it still fit in the /22?
4. In `nat_and_ipv6.py`, add a port-forward rule so that a web server at `192.168.1.50:80` is
   reachable at the public address on port 8080.
5. Compress `fe80:0000:0000:0000:0204:61ff:fe9d:f156` and `2001:0db8:0000:0000:0001:0000:0000:0001`.
   Why may `::` appear only once?

## References

- Fuller, V. & Li, T. 2006. *Classless Inter-domain Routing (CIDR)*. RFC 4632.
  <https://www.rfc-editor.org/rfc/rfc4632>
- Rekhter, Y. et al. 1996. *Address Allocation for Private Internets*. RFC 1918.
  <https://www.rfc-editor.org/rfc/rfc1918>
- Retana, A. et al. 2000. *Using 31-Bit Prefixes on IPv4 Point-to-Point Links*. RFC 3021.
  <https://www.rfc-editor.org/rfc/rfc3021>
- Srisuresh, P. & Egevang, K. 2001. *Traditional IP Network Address Translator*. RFC 3022.
  <https://www.rfc-editor.org/rfc/rfc3022>
- Deering, S. & Hinden, R. 2017. *Internet Protocol, Version 6 (IPv6) Specification*. RFC 8200.
  <https://www.rfc-editor.org/rfc/rfc8200>
- Hinden, R. & Deering, S. 2006. *IP Version 6 Addressing Architecture*. RFC 4291.
  <https://www.rfc-editor.org/rfc/rfc4291>
- Kawamura, S. & Kawashima, M. 2010. *A Recommendation for IPv6 Address Text Representation*.
  RFC 5952. <https://www.rfc-editor.org/rfc/rfc5952>
- Thomson, S., Narten, T. & Jinmei, T. 2007. *IPv6 Stateless Address Autoconfiguration*. RFC 4862.
  <https://www.rfc-editor.org/rfc/rfc4862>
- Python documentation: [`ipaddress`](https://docs.python.org/3/library/ipaddress.html).

[Course index](../README.md) · Previous: [Lecture 1](../01-how-data-moves/README.md) ·
Next: [Lecture 3 · Routing](../03-routing/README.md)
