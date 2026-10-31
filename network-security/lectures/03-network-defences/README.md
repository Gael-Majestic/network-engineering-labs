# Lecture 3 · Network defences

## Learning goals

By the end of this lecture you can:

1. apply three design principles: **default deny**, **least privilege** and **chokepoints**;
2. tell **stateless**, **stateful** and **next-generation** firewalls apart and place them in a network
   (perimeter, DMZ, internal segments);
3. explain **segmentation** and **zero trust**, and measure what they do to lateral movement;
4. say what **TLS**, **IPsec** and **WireGuard** protect, and what a VPN does not;
5. harden the network's own protocols (switching, routing, DNS);
6. choose **DDoS mitigations** for each attack family of lecture 2, and explain where rate limiting
   fails.

## 1. Three principles

- **Default deny.** A firewall rule set ends with "deny everything else". Every allowed flow is a
  decision someone made and can explain; anything nobody thought about is blocked.
- **Least privilege** (lecture 1), applied to the network: a host reaches only the services its job
  needs.
- **Chokepoints.** Traffic you want to control or watch must pass through a point where you can do
  so. A firewall nobody's traffic crosses protects nothing, and an IDS sensor sees only the links it
  is attached to (lecture 4).

## 2. Firewalls

[Lecture 6](../../../lectures/06-troubleshooting-and-security/README.md) of the networking course builds a stateless and a stateful packet filter; here is how the
families compare:

| Type | Decides on | Strength | Weakness |
|---|---|---|---|
| **Stateless** packet filter (router ACL) | each packet's addresses, ports, flags | fast, no state to exhaust | must allow return traffic by port ranges; easy to fool with crafted flags |
| **Stateful** firewall | packets *and* the connection table | allows replies only to connections opened from inside | the table can be filled (a SYN flood against the firewall itself) |
| **Next-generation** (NGFW) | the application and user, often with an IPS built in | rules like "allow Teams, deny BitTorrent" | must decrypt TLS to see much, which has its own privacy and security costs |
| **Web application firewall** (WAF) | HTTP requests | blocks SQL injection, cross-site scripting patterns | protects only HTTP applications |

The classic layout puts public services in a **DMZ** between two firewalls (or two interfaces of one):
the internet may reach the DMZ, the DMZ may reach only the specific internal services it needs, and
nothing from the internet reaches the internal network directly. A compromised web server is then
contained in the DMZ.

## 3. Segmentation and zero trust

A perimeter firewall assumes that the inside is trustworthy. After one phishing email, it is not.
**Segmentation** divides the internal network into zones (VLANs or subnets with firewalls between
them) and applies default deny between zones too. **Microsegmentation** takes this down to single
workloads, typically with host firewalls or the hypervisor.

### Example 2: lateral movement, flat versus segmented

[`examples/segmentation.py`](examples/segmentation.py) models a small company network with some
unpatched services and lets an attacker spread from one phished laptop:

```console
Flat network: the attacker controls 6 of 8 hosts
   laptop-1  initial compromise (phishing)
   laptop-2  from laptop-1 via smb/445
   printer   from laptop-1 via jetdirect/9100
   file-srv  from laptop-1 via smb/445
   db-srv    from laptop-1 via postgres/5432
   dc        from laptop-1 via smb/445

Segmented network: the attacker controls 3 of 8 hosts
   laptop-1  initial compromise (phishing)
   file-srv  from laptop-1 via smb/445
   dc        from laptop-1 via smb/445

In the flat network, 30 attacker-reachable host pairs never cross the perimeter sensor.
Segmentation forces east-west traffic through internal firewalls, where it can be logged and inspected.
```

Two honest lessons. Segmentation shrank the blast radius: the database, the other laptops and the
printer are out of reach. But it did **not** save the domain controller, because users must reach it
to log on, and its SMB service is vulnerable. Segmentation decides *which* weaknesses are exposed; it
does not remove the need to patch, and it does not replace detection. Its second benefit is
visibility: once traffic between zones crosses internal firewalls, it can be logged and inspected,
while in the flat network all 30 attacker paths stay invisible to a sensor at the perimeter.

**Zero trust** (NIST SP 800-207) goes further and drops the idea of a trusted inside altogether.
Among its tenets: every resource is protected the same way wherever the request comes from; access is
granted per session, after authenticating the user *and* checking the device; and access decisions
use as much current information as possible (identity, device health, behaviour). In practice that
means identity-aware proxies and policy engines in front of applications, instead of "you are on the
office VLAN, so you may connect".

## 4. Secure channels

| Technology | Layer | Typical use | Notes |
|---|---|---|---|
| **TLS 1.3** (RFC 8446) | above TCP (QUIC: above UDP) | HTTPS, mail, APIs | authenticates the server with a certificate (lecture 1); the client too with mutual TLS |
| **IPsec** (RFC 4301; IKEv2, RFC 7296) | IP | site-to-site VPNs between offices and clouds | protects all IP traffic between two gateways; ESP encrypts, IKE negotiates keys |
| **WireGuard** | IP, over UDP | remote access, modern site-to-site | small code base, fixed modern cryptography (Curve25519, ChaCha20-Poly1305) |

A VPN protects traffic *in transit between its endpoints*. It does not make the endpoints safe: a
remote-access VPN connects an infected home laptop to the internal network just as faithfully as a
clean one, which is one reason zero trust checks the device as well as the user.

## 5. Hardening the network itself

The protocols that run the network were mostly designed without authentication (lecture 2), so
switches, routers and resolvers need their own protection:

- **Switching:** port security (limit MAC addresses per port), **DHCP snooping** (only trusted ports
  may answer DHCP), **Dynamic ARP Inspection** (ARP replies must match the snooping table), and
  **802.1X** (a device authenticates before its port opens).
- **Routing:** **BCP 38** ingress filtering (lecture 2), authentication of routing protocol sessions,
  and **RPKI** route origin validation, which lets BGP routers reject announcements from networks
  that do not hold the prefix.
- **DNS:** **DNSSEC** signs answers, so forged ones can be rejected; DNS over TLS (RFC 7858) and over
  HTTPS (RFC 8484) hide queries from eavesdroppers (and from the network's own monitoring, a
  trade-off defenders have to manage).

## 6. Mitigating denial of service

Each attack family of lecture 2 needs a different tool:

| Attack | Mitigation |
|---|---|
| SYN flood (state) | SYN cookies (lecture 2); larger backlogs; SYN proxies in front of servers |
| UDP flood, amplification (bandwidth) | capacity upstream: **scrubbing centres** that filter traffic before it reaches the link; **anycast**, which spreads the flood over many sites |
| any flood aimed at one address | **remotely triggered black hole** (RFC 5635, BLACKHOLE community RFC 7999): ask the upstream provider to drop all traffic to the attacked address, sacrificing it to save the rest of the network |
| floods with a recognisable signature | **BGP FlowSpec** (RFC 8955): push filters such as "UDP from port 53, larger than 1,400 bytes" to upstream routers |
| abuse from a few heavy sources | **rate limiting** (example 1) |

### Example 1: what rate limiting can and cannot do

[`examples/rate_limiting.py`](examples/rate_limiting.py) puts a server that handles 500 packets per
second behind three policies and floods it with 2,000 packets per second:

```console
1. Flood of 2,000 packets/s from one attacking address
   none        legit traffic served  21.6%   attack packets processed  476/s   buckets      0
   per source  legit traffic served 100.0%   attack packets processed   11/s   buckets     21
   aggregate   legit traffic served  24.1%   attack packets processed  474/s   buckets      0

2. Flood of 2,000 packets/s from spoofed sources
   none        legit traffic served  22.6%   attack packets processed  484/s   buckets      0
   per source  legit traffic served  24.2%   attack packets processed  480/s   buckets 20,005
   aggregate   legit traffic served  23.8%   attack packets processed  476/s   buckets      0

3. What the numbers say
   - per-source limits defeat a few heavy sources, and fail completely once sources are spoofed;
   - against spoofing, they also cost the defender one bucket per fake address (state exhaustion);
   - an aggregate limit saves the server, but legitimate users lose as much as without it.
```

A rate limiter counts packets; it does not know which ones are hostile. To keep serving users during
a flood, something has to **tell attack traffic from legitimate traffic**: a signature, a learned
model of normal behaviour, or a classifier trained on labelled examples of both. That is the job of
intrusion detection, the subject of the next lecture.

## Key takeaways

- Default deny, least privilege, and chokepoints where traffic can be controlled and watched.
- Stateful firewalls track connections; NGFWs understand applications; a DMZ contains public
  services.
- Segmentation shrinks the blast radius and creates visibility, but exposed weaknesses must still be
  patched. Zero trust replaces "inside" with per-request checks of user and device.
- VPNs protect the path, not the endpoints.
- Match the DDoS defence to the resource being exhausted; rate limiting works only when the attack
  comes from identifiable sources.

## Exercises

1. Add a rule `("users", "data", 5432)` to `SEGMENTED` in `segmentation.py`, as a developer might
   request "just for testing". What happens, and how would you catch such a rule in a review?
2. In the segmented network, the attacker still reaches the domain controller. Propose two changes,
   one in the network and one on the host, and say what each costs.
3. Give the per-source bucket in `rate_limiting.py` a maximum table size, evicting the oldest entry.
   Does that fix the spoofed case? What does it do to the legitimate clients?
4. A company forces all DNS through its own resolvers and blocks DNS over HTTPS at the firewall.
   Argue for and against this from the point of view of security monitoring and of user privacy.
5. Your provider offers remotely triggered black holing. During a DNS reflection attack on your web
   server's address, what does using it achieve for the attacker?

## References

- NIST SP 800-41 Rev. 1, *Guidelines on Firewalls and Firewall Policy* (2009):
  <https://csrc.nist.gov/pubs/sp/800/41/r1/final>
- NIST SP 800-207, *Zero Trust Architecture* (2020): <https://csrc.nist.gov/pubs/sp/800/207/final>
- RFC 4301, *Security Architecture for the Internet Protocol*: <https://www.rfc-editor.org/rfc/rfc4301>
- WireGuard, *Protocol and cryptography*: <https://www.wireguard.com/protocol/>
- RFC 2697, *A Single Rate Three Color Marker*: <https://www.rfc-editor.org/rfc/rfc2697>
- RFC 5635, *Remote Triggered Black Hole Filtering with Unicast Reverse Path Forwarding (uRPF)*:
  <https://www.rfc-editor.org/rfc/rfc5635>
- RFC 7999, *BLACKHOLE Community*: <https://www.rfc-editor.org/rfc/rfc7999>
- RFC 8955, *Dissemination of Flow Specification Rules*: <https://www.rfc-editor.org/rfc/rfc8955>
- RFC 6811, *BGP Prefix Origin Validation* (RPKI): <https://www.rfc-editor.org/rfc/rfc6811>
- RFC 7858, *DNS over TLS*: <https://www.rfc-editor.org/rfc/rfc7858>; RFC 8484, *DNS Queries over
  HTTPS (DoH)*: <https://www.rfc-editor.org/rfc/rfc8484>
- MITRE ATT&CK, *Lateral Movement* (TA0008): <https://attack.mitre.org/tactics/TA0008/>
