# Lecture 1 · How data moves: layers, Ethernet, ARP and switching

## Learning goals

By the end of this lecture you can:

1. name the layers of the TCP/IP model, what each one is responsible for, and which devices work
   at which layer;
2. explain **encapsulation** and read the Ethernet, IPv4 and TCP headers of a real frame;
3. explain how a **switch** learns where hosts are, and when it floods;
4. explain how **ARP** maps an IP address to a MAC address, and what a host does with a packet for
   another network;
5. explain what **VLANs** and the **Spanning Tree Protocol** are for.

## 1. Layers

Networking is split into layers so that each problem is solved once: the web browser does not care
whether the bits travel over Wi-Fi or fibre. Each layer offers a service to the one above and uses
the one below.

| TCP/IP layer | OSI layers | Job | Address | Unit | Devices / examples |
|---|---|---|---|---|---|
| Application | 7, 6, 5 | what the program wants: web pages, names, mail | names, URLs | message | HTTP, DNS, TLS, SSH |
| Transport | 4 | deliver data between two *programs*; reliability (TCP) or not (UDP) | port | segment / datagram | TCP, UDP, QUIC |
| Internet | 3 | deliver packets between *hosts* across many networks | IP address | packet | IPv4, IPv6, ICMP; **routers** |
| Link | 2 | deliver frames between neighbours on one network | MAC address | frame | Ethernet, Wi-Fi; **switches** |
| Physical | 1 | bits as signals | — | bits | cables, fibre, radio; hubs, transceivers |

Engineers still talk in OSI numbers: a "layer 2 problem" is a switching/VLAN problem, a "layer 3
switch" also routes, a "layer 7 load balancer" understands HTTP.

## 2. Encapsulation

Going down the stack, each layer wraps the data from above in its own **header** (Ethernet also
adds a trailer, the frame check sequence). Going up at the receiver, each layer removes its header
and hands the rest up. Each header has a field that says what comes next: Ethernet's **EtherType**
(0x0800 = IPv4, 0x86DD = IPv6, 0x0806 = ARP), IPv4's **protocol** (6 = TCP, 17 = UDP, 1 = ICMP),
TCP's and UDP's **port numbers** (80 = HTTP, 443 = HTTPS, 53 = DNS).

```text
| Ethernet 14 B | IPv4 20 B | TCP 20 B |  HTTP request ...  | FCS 4 B |
  dst MAC         version     src port
  src MAC         TTL         dst port
  EtherType       protocol    seq / ack / flags / window
                  src IP, dst IP
```

### Example 1: building and dissecting a frame

[`examples/encapsulation.py`](examples/encapsulation.py) builds the frame for an HTTP request and
reads it back, header by header:

```console
Layer 2  Ethernet (14 bytes)
  destination MAC 02:00:00:00:00:02, source MAC 02:00:00:00:00:01, EtherType 0x0800 (IPv4)
Layer 3  IPv4 (20 bytes)
  version 4, header 20 bytes, total length 91, TTL 64
  protocol 6 (TCP), don't fragment=True, 192.168.1.10 -> 93.184.215.14
  checksum 0x4424; recomputed over the header it gives 0x0000 (valid)
Layer 4  TCP (20 bytes)
  ports 51514 -> 80 (HTTP), header 20 bytes, flags PSH+ACK=True
Layer 7  HTTP (51 bytes)
  GET /index.html HTTP/1.1

Flip one bit in the IPv4 header: checksum test gives 0xfeff (not 0): dropped.
```

Two things to notice. The **IP addresses** are the laptop's and the web server's, end to end; the
**MAC addresses** are only for this hop (the destination MAC is the default gateway's, see
section 4). And the IPv4 checksum covers only the IP header: routers recompute it at every hop
because the TTL changes. TCP has its own checksum over its segment, and Ethernet's FCS (a CRC)
protects each frame on each link.

The **MTU** (maximum transmission unit) of Ethernet is 1500 bytes of IP packet. With 40 bytes of
IPv4 and TCP headers, a full segment carries 1460 bytes of data (the TCP *MSS*).

## 3. Switches: learning and flooding

An Ethernet **switch** forwards frames between its ports using a **MAC address table** (also called
CAM table) that maps addresses to ports. It fills the table by itself:

1. **Learn:** for every frame received, record "source MAC is behind this port".
2. **Forward:** if the destination MAC is in the table, send the frame out of that one port.
3. **Flood:** if the destination is unknown, or is the broadcast address `ff:ff:ff:ff:ff:ff`, send it
   out of every port except the one it came in on.
4. **Age:** forget entries not seen for a while (300 s by default on most switches), so moved hosts
   are relearned.

A **hub** (layer 1) floods everything; a switch only floods until it has learned, which is why
switched networks scale and why one host normally cannot see others' unicast traffic.

## 4. ARP: from IP address to MAC address

To send an IP packet on Ethernet, a host needs the next hop's MAC address. The **Address
Resolution Protocol** (RFC 826) asks for it with a broadcast, "who has 192.168.1.20? tell
192.168.1.10", and the owner answers with a unicast reply. Hosts cache answers (`arp -a` on Windows,
`ip neigh` on Linux).

But which IP address does a host ARP for? It compares the destination with its own subnet
(lecture 2):

- destination **in my subnet** → ARP for the destination itself and deliver directly;
- destination **elsewhere** → ARP for the **default gateway** (the router) and send the frame to the
  router's MAC, with the far host's IP address still in the IP header.

### Example 2: a switch learns while ARP runs

[`examples/switch_and_arp.py`](examples/switch_and_arp.py)

```console
1. A broadcasts an ARP request for 192.168.1.20      -> out of port(s) [2, 3, 4] (B, C, D); MAC table {'A': 1}
2. B replies (unicast) with its MAC address          -> out of port(s) [1] (A); MAC table {'A': 1, 'B': 2}
3. A sends the IP packet to B's MAC                  -> out of port(s) [2] (B); MAC table {'A': 1, 'B': 2}
```

Security note: ARP has no authentication. Any host can send replies claiming another's IP address
(**ARP spoofing**) and intercept traffic; switches defend with *Dynamic ARP Inspection* and *DHCP
snooping*. IPv6 replaces ARP with **Neighbor Discovery** (ICMPv6).

## 5. VLANs and loops

A **broadcast domain** is the set of hosts that receive each other's broadcasts: everything on one
switched network. Large broadcast domains waste bandwidth and are a security risk. **VLANs** (IEEE
802.1Q) split one physical switch into several logical ones: ports are assigned to a VLAN, and
traffic between VLANs must go through a router (or a layer 3 switch). Links that carry several VLANs
between switches are **trunks**; each frame carries a 4-byte 802.1Q tag with a 12-bit VLAN ID
(1–4094).

Redundant links between switches create **loops**, and Ethernet frames have no TTL: a broadcast
would circulate forever and multiply (a *broadcast storm*). The **Spanning Tree Protocol** (IEEE
802.1D, now RSTP 802.1w) blocks redundant ports to form a loop-free tree and unblocks them when an
active link fails.

## Key takeaways

- Each layer has one job and one kind of address: MAC for the link, IP for the path, port for the
  program.
- Encapsulation: every header names what is inside it (EtherType, protocol, port).
- IP addresses stay the same end to end; MAC addresses change at every router hop.
- Switches learn from source addresses and flood only broadcasts and unknown destinations.
- ARP resolves the **next hop**: the destination if it is local, otherwise the default gateway.

## Exercises

1. In `encapsulation.py`, change the payload to 1460 bytes. What is the IPv4 total length? What
   happens with 1461 bytes on a 1500-byte MTU link (see lecture 6)?
2. Capture your own traffic with Wireshark (filter `arp or icmp`), ping a host on your network and
   then one on the internet. Which MAC address do the frames to the internet host carry?
3. Extend `switch_and_arp.py` with entry ageing: after 300 s without a frame from B, what does the
   switch do with the next frame to B?
4. Why must traffic between two VLANs on the same switch go through a router?
5. Why does a switch learn from the *source* address of frames and never from the destination?

## References

- Postel, J. 1981. *Internet Protocol*. RFC 791. <https://www.rfc-editor.org/rfc/rfc791>
- Plummer, D. 1982. *An Ethernet Address Resolution Protocol*. RFC 826. <https://www.rfc-editor.org/rfc/rfc826>
- Hornig, C. 1984. *A Standard for the Transmission of IP Datagrams over Ethernet Networks*. RFC 894.
  <https://www.rfc-editor.org/rfc/rfc894>
- Braden, R. (ed.) 1989. *Requirements for Internet Hosts: Communication Layers*. RFC 1122.
  <https://www.rfc-editor.org/rfc/rfc1122>
- Eddy, W. (ed.) 2022. *Transmission Control Protocol (TCP)*. RFC 9293. <https://www.rfc-editor.org/rfc/rfc9293>
- Braden, R., Borman, D. & Partridge, C. 1988. *Computing the Internet Checksum*. RFC 1071.
  <https://www.rfc-editor.org/rfc/rfc1071>
- IEEE 802.1Q (VLAN bridging) and IEEE 802.1D (MAC bridges and spanning tree), available from the
  [IEEE GET program](https://ieeexplore.ieee.org/browse/standards/get-program/page/series?id=68).
- Python documentation: [`struct`](https://docs.python.org/3/library/struct.html).

[Course index](../README.md) · Next: [Lecture 2 · IP addressing](../02-ip-addressing/README.md)
