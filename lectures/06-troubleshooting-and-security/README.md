# Lecture 6 · Troubleshooting and security

## Learning goals

By the end of this lecture you can:

1. troubleshoot a connectivity problem **layer by layer**, with a method instead of guesses;
2. explain **ICMP** and how `ping` and `traceroute` work, and read their output correctly;
3. explain the **MTU**, fragmentation and **path MTU discovery**, and recognise an MTU black hole;
4. write **firewall rules** that work (first match, implicit deny) and explain **stateless** versus
   **stateful** filtering;
5. name the basic building blocks of a secure network: segmentation, least privilege, encryption and
   monitoring.

## 1. A method for troubleshooting

"The network is down" is a symptom, not a diagnosis. Work through the layers, bottom up (or top down
from the application error), and test one hypothesis at a time:

| Layer | Question | Tools |
|---|---|---|
| 1 Physical | link up? errors on the interface? | link lights, `ip link`, `show interfaces` (CRC errors, drops) |
| 2 Link | right VLAN? does ARP resolve the gateway? | `arp -a`, `ip neigh`, switch MAC table |
| 3 Network | right IP, mask, gateway? is there a route? | `ipconfig` / `ip addr`, `ip route`, `ping`, `traceroute` |
| 4 Transport | is the port open? is something filtering it? | `ss -tlnp`, `Test-NetConnection host -Port 443`, `nc -vz`, a capture |
| 7 Application | does the name resolve? certificate valid? what does the server log say? | `nslookup` / `dig`, `curl -v`, server logs |

Two rules save hours: **change one thing at a time**, and **capture packets** (Wireshark, `tcpdump`)
when the symptoms do not make sense, because packets do not lie.

## 2. ICMP, ping and traceroute

**ICMP** (RFC 792; ICMPv6, RFC 4443) carries error and diagnostic messages for IP. Common types:
echo request/reply (8/0, used by ping), destination unreachable (3, with codes such as 3 "port
unreachable" and 4 "fragmentation needed"), and time exceeded (11).

- `ping` sends echo requests and measures the round-trip time and loss. No reply does *not* prove the
  host is down: many hosts and firewalls drop echo requests.
- `traceroute` (Linux: UDP probes to high ports; Windows `tracert`: ICMP echo) sends probes with
  increasing **TTL**. Each router where the TTL hits zero returns *time exceeded*, revealing itself.

### Example 1: traceroute and path MTU discovery

[`examples/traceroute_and_mtu.py`](examples/traceroute_and_mtu.py)

```console
1. traceroute 93.184.215.14
   1  192.168.1.1         2.0 ms
   2  196.21.45.1        14.0 ms
   3  * * *                    *
   4  41.0.12.5          36.0 ms
   5  102.65.4.17        44.0 ms
   6  93.184.215.14      48.0 ms   (destination)
```

Reading traceroute well: `* * *` in the middle with later hops answering means that router does not
send ICMP (or rate-limits it), **not** that traffic is lost there. Latency that jumps at one hop and
stays high afterwards points at that link (a long distance or congestion); a jump at one hop only is
usually the router being slow to *answer*, not to *forward*. Return paths can differ from the
forward path, so `traceroute` from both ends.

## 3. MTU, fragmentation and black holes

Every link has an **MTU** (Ethernet: 1500 bytes). Tunnels and VPNs add headers and lower it (for
example 1400 on an IPsec or GRE tunnel, 1492 with PPPoE). IPv4 routers *can* fragment packets that
are too big, but fragmentation is slow and fragile, so TCP sets **don't fragment** and relies on
**path MTU discovery**: the router that cannot forward replies with ICMP *fragmentation needed* and
the next-hop MTU, and the sender lowers its packet size. IPv6 routers never fragment; they always
send ICMPv6 *packet too big*.

If a firewall drops **all** ICMP, the sender never learns. Small packets work (ping, the TCP
handshake, the start of a page), full-size packets vanish, and connections hang: a **PMTUD black
hole**, one of the most confusing problems in networking.

```console
2. Path MTU discovery: the handshake (60-byte packets) works in both cases
   ICMP allowed:   1500-byte packet dropped; ICMP 'fragmentation needed, next-hop MTU 1400' -> 1400-byte packet delivered
   ICMP blocked:   1500-byte packet lost, no ICMP received: retransmit the same size -> ... (the connection hangs)
```

Fixes: allow ICMP type 3 code 4 (and ICMPv6 type 2) through firewalls (RFC 4890 lists what to permit),
clamp the TCP MSS on the tunnel router, or use packetization-layer PMTUD (RFC 4821). Test with
`ping -f -l 1472 host` (Windows) or `ping -M do -s 1472 host` (Linux): 1472 bytes of data + 28 bytes of
headers = 1500.

## 4. Firewalls

A firewall decides, for every packet, whether to permit or deny it, based on rules about addresses,
protocols and ports.

- Rules are evaluated **top down, first match wins**. Specific rules go above general ones.
- Every rule list ends with an **implicit deny**: what is not explicitly permitted is dropped.
- A **stateless** filter (a classic router ACL) judges each packet alone, so to let replies in it must
  open whole port ranges, and anyone who forges a source port can use them.
- A **stateful** firewall keeps a **connection table**: it applies the rules to the first packet of a
  connection, then permits exactly the packets that belong to it, in both directions. All modern
  firewalls, cloud security groups and host firewalls (`nftables`, Windows Defender Firewall) are
  stateful.

### Example 2: rule order, stateless and stateful

[`examples/firewall.py`](examples/firewall.py)

```console
packet                                  wrong order  stateless  stateful
user opens https://www.google.com       permit       permit     permit
  the web server's reply                deny         permit     permit
visitor connects to our web server      deny         permit     permit
  our server's reply                    permit       permit     permit
attacker, source port 443, to RDP       deny         permit     deny
attacker to SSH                         deny         deny       deny
```

**Next-generation firewalls** add application awareness (identifying applications regardless of
port), intrusion prevention and TLS inspection; **web application firewalls** filter HTTP requests.

## 5. Building blocks of a secure network

- **Segmentation**: separate users, servers, management interfaces, guests and IoT into VLANs or
  subnets (lecture 1), with a firewall between them, so one compromised laptop cannot reach
  everything. Zero-trust architectures push this down to every connection.
- **Least privilege**: permit only the ports and sources needed; never expose management (SSH, RDP,
  database ports) to the internet; use a VPN or bastion host.
- **Secure the protocols**: SSH instead of Telnet, HTTPS/TLS everywhere, SNMPv3, authenticated routing
  protocols, DHCP snooping and dynamic ARP inspection on access switches.
- **Visibility**: log firewall decisions, collect flow records (NetFlow/IPFIX, like the flows this
  repository builds from captures), and alert on anomalies; this is the data intrusion detection
  systems learn from.
- **Keep it simple and documented**: unused rules accumulate; review them regularly. Most breaches
  exploit misconfiguration, not exotic attacks.

## Key takeaways

- Troubleshoot by layer, one hypothesis at a time, and capture packets when in doubt.
- `ping` and `traceroute` run on ICMP; silence does not always mean failure.
- Do not block all ICMP: "fragmentation needed" is essential for path MTU discovery.
- Firewall rules: top-down, first match, implicit deny. Stateful filtering permits replies precisely;
  stateless filtering has to open ranges.
- Security is segmentation + least privilege + secure protocols + visibility.

## Exercises

1. Run `tracert` (Windows) or `traceroute` (Linux) to a site abroad. Where does the latency jump, and
   why? Are there `* * *` hops?
2. Find your path MTU to a remote host with `ping` and the don't-fragment flag, decreasing the size
   until it works.
3. In `traceroute_and_mtu.py`, add a second tunnel with an MTU of 1300 after the first. How many ICMP
   messages does the sender need now?
4. In `firewall.py`, add a rule allowing SSH only from the admin network `10.0.0.200/29`. Where must it
   go in each rule list?
5. A user can open some web pages but others hang half-loaded, and only over the VPN. Propose a
   hypothesis and a test that confirms or rejects it.

## References

- Postel, J. 1981. *Internet Control Message Protocol*. RFC 792. <https://www.rfc-editor.org/rfc/rfc792>
- Conta, A., Deering, S. & Gupta, M. 2006. *Internet Control Message Protocol (ICMPv6) for the Internet
  Protocol Version 6 (IPv6) Specification*. RFC 4443. <https://www.rfc-editor.org/rfc/rfc4443>
- Mogul, J. & Deering, S. 1990. *Path MTU Discovery*. RFC 1191. <https://www.rfc-editor.org/rfc/rfc1191>
- Mathis, M. & Heffner, J. 2007. *Packetization Layer Path MTU Discovery*. RFC 4821.
  <https://www.rfc-editor.org/rfc/rfc4821>
- Davies, E. & Mohacsi, J. 2007. *Recommendations for Filtering ICMPv6 Messages in Firewalls*.
  RFC 4890. <https://www.rfc-editor.org/rfc/rfc4890>
- Scarfone, K. & Hoffman, P. 2009. *Guidelines on Firewalls and Firewall Policy*. NIST SP 800-41 Rev. 1.
  <https://csrc.nist.gov/pubs/sp/800/41/r1/final>
- Rose, S. et al. 2020. *Zero Trust Architecture*. NIST SP 800-207.
  <https://csrc.nist.gov/pubs/sp/800/207/final>
- Wireshark User's Guide: <https://www.wireshark.org/docs/wsug_html_chunked/>

[Course index](../README.md) · Previous: [Lecture 5](../05-dns/README.md) ·
Next: [Lecture 7 · DHCP](../07-dhcp/README.md)
