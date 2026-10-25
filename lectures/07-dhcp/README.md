# Lecture 7 · DHCP: automatic addressing

## In this lecture you will learn

- what a device needs before it can use an IP network, and why nobody configures it by hand;
- the four-message **DORA** exchange, and why it uses broadcasts;
- **leases**: renewal at T1 and T2, release, expiry, and reservations;
- **DHCP relay**: one server for many subnets;
- the main DHCP options, the message format, and DHCP's security problems;
- how IPv6 does the same job (SLAAC and DHCPv6).

## 1. The problem

To communicate, a host needs at least four settings (lecture 2): an **IP address**, a **subnet mask**, a **default gateway**
and a **DNS server**. Typing them on every laptop, phone and printer does not scale, and mistakes (a duplicate address, a wrong
mask) cause problems that are hard to find. The **Dynamic Host Configuration Protocol** (DHCP, RFC 2131) hands them out
automatically from a central **server** (a router, a firewall, or a Windows/Linux server), and takes addresses back when devices
leave.

## 2. DORA: four messages

A new device has **no address** and does not know where the server is, so it starts with a **broadcast**. DHCP runs over UDP:
clients use port **68**, servers port **67**.

```mermaid
sequenceDiagram
    participant C as Client (no address yet)
    participant S as DHCP server 192.168.10.1
    C->>S: DISCOVER  from 0.0.0.0 to 255.255.255.255 "is there a DHCP server?"
    S->>C: OFFER     "you can have 192.168.10.100, mask /24, router .1, DNS .1, for 1 hour"
    C->>S: REQUEST   broadcast "I take 192.168.10.100 from server 192.168.10.1"
    S->>C: ACK       "confirmed: the lease is yours"
```

- **Discover**: the client broadcasts, with its MAC address and a random **transaction id (xid)** to match the replies.
- **Offer**: each server that has a free address offers one, with the options (mask, router, DNS, lease time).
- **Request**: the client accepts **one** offer. It broadcasts the request so that other servers that made offers know they were
  not chosen and can withdraw them.
- **Ack**: the server confirms. The client may first check with ARP that nobody else is already using the address (an ARP probe),
  then configures it. If something changed in between, the server answers **NAK** and the client starts again.

`ipconfig /all` (Windows) or `ip addr` and `nmcli` (Linux) show the lease you received; `ipconfig /release` and `ipconfig /renew`
run the exchange again.

## 3. Leases

An address is **lent**, not given, for a **lease time** (often hours to days on office networks, minutes on public Wi-Fi):

```text
 0%                    50% (T1)                     87.5% (T2)                 100%
 |─── lease obtained ─────|───── renewing ─────────────|──── rebinding ──────────|── expired
                          unicast REQUEST to the       broadcast REQUEST to      stop using
                          server that gave the lease   ANY server                the address
```

- At **T1** (half the lease) the client asks its server, by **unicast**, to extend the lease. Normally the server says yes, and the
  client keeps the same address indefinitely while it stays connected.
- If that server does not answer, at **T2** (87.5%) the client broadcasts, so any DHCP server can extend it.
- If the lease **expires**, the client must stop using the address and start again with DORA.
- A client that leaves politely sends **RELEASE**; one that simply disappears (a phone walking out of the building) keeps the
  address **reserved until its lease expires**. That is why a busy guest network with long leases runs out of addresses.

**Reservations** (static leases) tie an address to a MAC address, so a printer or a server always gets the same address while still
being managed centrally.

## 4. DHCP relay: one server, many subnets

Broadcasts do not cross routers (lecture 3), so a DISCOVER from the warehouse subnet never reaches a server in the head office.
Rather than run a server in every subnet, the router interface on that subnet acts as a **relay agent** (Cisco calls the setting
`ip helper-address`):

```text
 warehouse 10.20.0.0/24                       router                         server subnet
 [scanner] ── DISCOVER (broadcast) ──►  relay on 10.20.0.1  ── unicast DISCOVER, giaddr=10.20.0.1 ──► [DHCP server]
                                                            ◄── OFFER for 10.20.0.100 ─────────────
```

The relay writes its own address into the **giaddr** field; the server uses it to pick the right **scope** (pool and options) for
that subnet. One server can then serve hundreds of subnets.

## 5. Options and the message

A DHCP message keeps the layout of its ancestor, BOOTP: a 236-byte fixed header (`op`, `xid`, `ciaddr`, **`yiaddr`** "your address",
`giaddr`, `chaddr` the client's MAC, ...), a 4-byte **magic cookie** (`63 82 53 63`), then a list of **options** (RFC 2132), each as
code, length, value:

| Option | Meaning |
|---|---|
| 53 | message type (1 DISCOVER, 2 OFFER, 3 REQUEST, 5 ACK, 6 NAK, 7 RELEASE) |
| 1 | subnet mask |
| 3 | router (default gateway) |
| 6 | DNS servers |
| 15 | domain name |
| 51 | lease time, in seconds |
| 54 | server identifier |
| 55 | parameter request list (what the client asks for) |
| 66 / 67 | TFTP server and boot file name (network booting: PXE, IP phones) |
| 82 | relay agent information (which switch port the request came from) |

## 6. Security

DHCP has **no authentication**: whoever answers first is believed.

- **Rogue DHCP server**: a misconfigured home router plugged into the office, or an attacker's laptop, answers DISCOVERs and hands
  out wrong addresses, or names *itself* as the default gateway and DNS server to intercept traffic (a man-in-the-middle).
- **Starvation**: an attacker sends thousands of DISCOVERs with fake MAC addresses until the pool is empty.

Switches defend with **DHCP snooping**: only ports marked *trusted* (the uplinks towards the real server) may send OFFERs and ACKs; the
switch builds a table of which address was leased to which port, which then powers **Dynamic ARP Inspection** and IP source guard
(lecture 1). Port security limits MAC addresses per port against starvation.

## 7. IPv6

IPv6 hosts usually configure themselves with **SLAAC** (lecture 2): routers advertise the /64 prefix, and hosts build their own
address. **DHCPv6** (RFC 8415, UDP ports 546/547) is used when the network wants central control of addresses, and in its *stateless*
form only to hand out options such as DNS servers. Router advertisements say which method the network uses.

## Examples

- [`examples/dhcp_server.py`](examples/dhcp_server.py): a server with two scopes follows laptops through DORA, renewals at T1, a printer
  reservation, a phone that disappears without releasing, pool exhaustion, and a relay with giaddr.
- [`examples/dhcp_packet.py`](examples/dhcp_packet.py): a DISCOVER and an OFFER built and parsed byte by byte, then sent through this
  repository's pcap writer and reader.

```console
4. A phone joins, then leaves without releasing its address
  t=   300s  server   (no OFFER: no free address)
  ... the phone's lease expires at t=3700s; its address is free again
  t=  3800s  server   ACK       laptop4 now uses 192.168.10.103
```

## Key takeaways

- DHCP gives hosts their address, mask, gateway and DNS servers automatically, over UDP 67/68.
- DORA: Discover and Request are broadcast; Offer and Ack carry the settings.
- Addresses are leased: renew at T1 (unicast) and T2 (broadcast); unreleased addresses return only when the lease expires.
- Reservations give fixed addresses centrally; relay agents (with giaddr) let one server serve many subnets.
- DHCP is unauthenticated: protect it with DHCP snooping on the switches.

## Exercises

1. Run `ipconfig /all` (or `ip addr` and `nmcli device show`) and find your address, mask, gateway, DNS server, DHCP server and lease
   times.
2. In `dhcp_server.py`, change the lease time to 300 seconds. What happens at step 4, and why do public Wi-Fi networks use short
   leases?
3. Capture `ipconfig /renew` with Wireshark (filter `dhcp`). Which of the four DORA messages do you see, and why?
4. Add option 15 (domain name, `corp.example.com`) to the OFFER in `dhcp_packet.py` and check that the parser shows it.
5. A user complains that their laptop has the address `169.254.12.34`. What does this mean, and what would you check first?

## References

- Droms, R. 1997. *Dynamic Host Configuration Protocol*. RFC 2131. <https://www.rfc-editor.org/rfc/rfc2131>
- Alexander, S. & Droms, R. 1997. *DHCP Options and BOOTP Vendor Extensions*. RFC 2132.
  <https://www.rfc-editor.org/rfc/rfc2132>
- Patrick, M. 2001. *DHCP Relay Agent Information Option*. RFC 3046. <https://www.rfc-editor.org/rfc/rfc3046>
- Cheshire, S., Aboba, B. & Guttman, E. 2005. *Dynamic Configuration of IPv4 Link-Local Addresses*. RFC 3927.
  <https://www.rfc-editor.org/rfc/rfc3927>
- Mrugalski, T. et al. 2018. *Dynamic Host Configuration Protocol for IPv6 (DHCPv6)*. RFC 8415.
  <https://www.rfc-editor.org/rfc/rfc8415>
- Microsoft Learn: [Dynamic Host Configuration Protocol (DHCP) on Windows Server](https://learn.microsoft.com/en-us/windows-server/networking/technologies/dhcp/dhcp-top).

[Course index](../README.md) · Previous: [Lecture 6](../06-troubleshooting-and-security/README.md) ·
Next: [Lecture 8 · Active Directory](../08-active-directory/README.md)
