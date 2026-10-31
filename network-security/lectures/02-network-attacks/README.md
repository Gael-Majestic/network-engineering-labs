# Lecture 2 · Network attacks

## Learning goals

By the end of this lecture you can:

1. place a network attack in the stages of an intrusion, using the **kill chain** and **MITRE ATT&CK**;
2. explain how **port scans** work and what they look like on the wire;
3. explain **spoofing** at layers 2, 3 and 7 (ARP, IP, DNS), and why TCP resists IP spoofing while UDP
   does not;
4. classify **denial-of-service** attacks (volumetric, protocol, application) and explain the
   **SYN flood**, the **UDP flood** and **reflection with amplification**;
5. describe each of these attacks as **flows**, the form in which an IDS and the CIC-DDoS2019
   dataset record them.

## 1. How an intrusion unfolds

Attacks are rarely one packet. Lockheed Martin's **Cyber Kill Chain** (Hutchins, Cloppert & Amin, 2011)
describes an intrusion as seven stages: reconnaissance, weaponisation, delivery, exploitation,
installation, command and control, and actions on objectives. Its point for defenders: break *any*
link and the intrusion fails, and every stage leaves traces that can be detected.

**MITRE ATT&CK** is the more detailed, widely used catalogue: 14 *tactics* (the attacker's goals,
from Reconnaissance to Impact) and hundreds of *techniques* (how each goal is reached), each with
real examples and detection advice. This lecture touches four tactics:

| ATT&CK tactic | Technique (ID) | Section |
|---|---|---|
| Reconnaissance / Discovery | Active Scanning (T1595), Network Service Discovery (T1046) | 2 |
| Credential Access / Collection | Adversary-in-the-Middle (T1557), incl. ARP poisoning (T1557.002) | 3 |
| Impact | Network Denial of Service (T1498): direct flood (T1498.001), reflection amplification (T1498.002) | 4 |
| Impact | Endpoint Denial of Service (T1499), incl. OS exhaustion flood (T1499.001), e.g. SYN floods | 4 |

## 2. Reconnaissance: port scanning

Before attacking a service, an attacker finds it. A **SYN scan** (the default of `nmap` when run with
privileges) sends a SYN to each port and reads the answer, using the TCP rules from
[lecture 4](../../../lectures/04-tcp-and-udp/README.md) of the networking course:

| Answer | Meaning |
|---|---|
| SYN-ACK | **open**: something listens (the scanner sends RST instead of completing the handshake) |
| RST | **closed**: the host is up, nothing listens |
| nothing, or ICMP unreachable | **filtered**: a firewall drops or rejects the probe |

On the wire a scan is distinctive: **one source, many destination ports (or hosts), and almost every
connection only one or two packets long**. As flows, a vertical scan of 1,000 ports is 1,000 tiny
flows from one address in a few seconds. That shape is easy to spot with a threshold on "distinct
ports per source per minute", which is how the earliest scan detectors worked; slow scans spread over
days are designed to slip under such thresholds.

## 3. Spoofing and interception

**Spoofing** means forging an identity. Each layer has its own version:

- **ARP spoofing (layer 2).** ARP has no authentication: any host on the LAN can announce "the
  gateway's IP is at *my* MAC". Victims then send their traffic through the attacker, who forwards it
  and reads or alters it: a man in the middle inside the LAN. Defences: Dynamic ARP Inspection on the
  switches, which checks ARP against the DHCP snooping table, and encryption, so that intercepted
  traffic is useless.
- **IP spoofing (layer 3).** Anyone can write any source address into a packet. The packet still
  arrives; only the *answer* goes to the forged address. That decides what spoofing is good for:
  - **TCP resists it.** The server's SYN-ACK goes to the real owner of the address, so the attacker
    never learns the server's random initial sequence number and cannot complete the handshake.
    Spoofed TCP is useful only for attacks that need no handshake, such as the SYN flood.
  - **UDP has no handshake.** A spoofed UDP request is processed in full, and its answer is sent to
    the forged address. That is the basis of reflection attacks (section 4.3).
- **DNS spoofing (application layer).** An attacker who races a forged answer to a resolver before the
  real one arrives can poison its cache, so every user of the resolver is sent to the attacker's
  address. Kaminsky (2008) showed how to make the race easy; resolvers now randomise the source port
  as well as the 16-bit query ID, and DNSSEC signs the answers.

## 4. Denial of service

A **denial-of-service** (DoS) attack attacks availability. When many machines (usually a **botnet** of
compromised devices) attack together, it is a **distributed** DoS (DDoS). The Mirai botnet of 2016,
built from routers and cameras with default passwords, reached attacks of more than 600 Gbit/s
(Antonakakis et al., 2017).

DoS attacks fall into three families:

| Family | Exhausts | Examples | Measured in |
|---|---|---|---|
| **Volumetric** | the bandwidth of the victim's links | UDP flood, reflection and amplification | bits per second |
| **Protocol** (state exhaustion) | tables in servers, firewalls, load balancers | SYN flood, fragment floods | packets per second |
| **Application** | the application's CPU, memory or database | HTTP floods, slow requests (Slowloris) | requests per second |

The CIC-DDoS2019 dataset (Sharafaldin et al., 2019), on which my study is based, records attacks of
all three kinds. The study uses three of the protocol and volumetric ones: the **SYN flood**, the **UDP
flood** and **DNS reflection** (labelled `Syn`, `UDP` and `DrDoS_DNS`), plus benign traffic.

### 4.1 The SYN flood

The TCP handshake makes the server keep state *before* the client has proved anything: after the SYN,
the server stores a **half-open connection** in a fixed-size **backlog** and waits for the ACK. A SYN
flood fills the backlog with SYNs from spoofed addresses that will never send that ACK (RFC 4987).

### Example 1: filling the backlog, and SYN cookies

[`examples/syn_flood_and_cookies.py`](examples/syn_flood_and_cookies.py)

```console
1. Backlog of 256 half-open connections, 300 spoofed SYNs per second
   the backlog is full after 0.88 s and stays full while the flood lasts
   real clients served: 0 of 30
   the same clients without the flood: 30 of 30

2. SYN cookies: no state is kept, every client is served
   real clients served: 30 of 30; state held for the 6000 spoofed SYNs: none

3. What an attacker can and cannot do against cookies
   blind ACKs with guessed numbers accepted: 0 of 20000 (chance per guess below 2^-24)
   a correct cookie replayed 200 s later accepted: False
   a client offering MSS 9000 is rebuilt with MSS 8960
```

300 packets per second is a trickle: about 20 kB/s of SYNs takes the service down completely. This
is why protocol attacks are measured in packets per second, not bits.

**SYN cookies** (Bernstein, 1996) remove the state. The server writes a time counter, the client's
MSS and a MAC of the connection's addresses and ports *into its own initial sequence number*, and
forgets the SYN. A real client's ACK carries that number + 1 back, so the server can check the MAC and
rebuild the connection; a spoofed SYN costs it one SYN-ACK and nothing else. The price is visible in
the last line: only a few bits are free, so the MSS is rounded to one of a few values, and other SYN
options (window scaling, SACK) are lost unless TCP timestamps carry them, as Linux arranges. Linux
turns cookies on automatically when the backlog overflows (`net.ipv4.tcp_syncookies = 1`).

**As flows**, a spoofed SYN flood is a cloud of one-packet TCP flows: SYN flag only, no payload, no
answer from a live client, random source addresses and ports, one destination port. With hundreds of
thousands of them, they are among the easiest flows for a classifier to recognise, *if* the flow
meter records them correctly (lecture 4).

### 4.2 The UDP flood

The simplest volumetric attack: send UDP datagrams to the victim as fast as possible, often to random
ports. The victim's link fills up, and for every closed port the victim also spends effort answering
with ICMP "port unreachable" (which operating systems therefore rate-limit). As flows: long runs of
equal-sized UDP datagrams in one direction, with tiny gaps between them and nothing coming back.

### 4.3 Reflection and amplification

Combine UDP spoofing with a service whose answer is bigger than its question. The attacker sends
small queries to thousands of **reflectors** (open DNS resolvers, NTP servers, memcached servers),
with the victim's address as the source. The reflectors answer the victim. Rossow (2014) measured the
**bandwidth amplification factor** (answer bytes ÷ query bytes) of 14 UDP protocols; CISA's advisory
lists, among others:

| Protocol | Amplification factor (CISA TA14-017A) |
|---|---|
| DNS (open resolvers) | 28 to 54 |
| NTP (`monlist`) | 556.9 |
| CharGEN | 358.8 |
| SSDP | 30.8 |
| SNMPv2 | 6.3 |
| Memcached | 10,000 to 51,000 |

### Example 2: amplification, the victim's view, and the fix

[`examples/reflection_amplification.py`](examples/reflection_amplification.py)

```console
1. Amplification
   attacker sends    2000 queries,   128,000 bytes
   victim receives   4000 packets, 5,888,000 bytes
   bandwidth amplification factor 46: a 10 Mbit/s uplink becomes 460 Mbit/s at the victim

2. The victim's view, as flows
   50 flows, from 50 different DNS servers, all from source port 53
   every flow: UDP, forward packet size 1472 with no spread, no packet in the other direction
   an ordinary lookup for comparison: 1 query of 34 bytes, 1 answer

3. Ingress filtering (BCP 38) at the attacker's ISP
   forged queries forwarded: 0 of 2000; the customer's real lookup: forwarded
```

Three points:

1. **Reflection hides the attacker.** Every packet the victim receives comes from a real DNS server,
   from port 53. Blocking those servers would also block the victim's own name resolution.
2. **The answers are fragmented.** A 2,944-byte answer does not fit in one 1,500-byte Ethernet frame,
   so IP splits it into two packets of 1,472 payload bytes. In CIC-DDoS2019 the `DrDoS_DNS` flows
   show exactly this pattern, which is why my study's simulator has to model fragmentation.
3. **The fix is upstream.** The victim can only absorb or scrub the flood (lecture 3). The network
   that lets a customer send packets with someone else's source address can stop it at the source:
   **ingress filtering**, BCP 38 (RFC 2827). It has been best practice since 2000 and is still not
   deployed everywhere, which is why reflection attacks continue.

## 5. The attacks as an IDS sees them

The last section of each attack above described its **flow shape**. Put together, they are the
starting point for detection (lecture 4) and for the four classes of my study:

| Class | Protocol | Forward direction | Backward direction | Timing |
|---|---|---|---|---|
| Benign (web, DNS, …) | TCP or UDP | requests of varied sizes | responses, often larger | human and application rhythms, a full handshake and close |
| SYN flood | TCP | 1 packet (occasionally a few), SYN only, no payload | nothing (or a SYN-ACK to a spoofed address) | very short, enormous numbers of flows |
| UDP flood | UDP | many packets of one size | nothing | tiny, regular gaps |
| DNS reflection | UDP | many answers from port 53, 1,472-byte fragments | nothing | bursts from many reflectors |

The shapes look easy to tell apart, and in a clean laboratory dataset they mostly are. Lecture 4
explains why that is less reassuring than it sounds.

## Key takeaways

- Intrusions have stages (kill chain, ATT&CK); each stage leaves traces a defender can detect.
- A SYN scan reads open, closed and filtered ports from SYN-ACK, RST and silence.
- Spoofing is cheap: ARP and UDP have no authentication; TCP's handshake defeats blind IP spoofing.
- DoS attacks exhaust bandwidth (volumetric), state (protocol) or the application.
- SYN cookies make the server stateless until the client proves it received the SYN-ACK.
- Reflection hides the attacker; amplification multiplies the traffic; BCP 38 stops both at the
  source.

## Exercises

1. A scan sends one SYN per second to one port on each of 65,536 hosts. Which detector of section 2
   would miss it, and what would you measure instead?
2. In `syn_flood_and_cookies.py`, raise the backlog to 4,096 and run again. How long does the
   backlog last now, and what attack rate would fill it again? Is a bigger backlog a defence?
3. Why does a SYN cookie include a time counter? Remove it from the MAC and show the attack it allows.
4. NTP's `monlist` command returned the last 600 hosts that had contacted the server. Explain from
   that fact alone why its amplification factor is so much larger than DNS's.
5. Change `ANSWER_BYTES` in `reflection_amplification.py` to 4,000. How many fragments does each
   answer become, and how would that change the flow features of the victim's flows?

## References

- Hutchins, E. M., Cloppert, M. J. & Amin, R. M. 2011. *Intelligence-Driven Computer Network Defense
  Informed by Analysis of Adversary Campaigns and Intrusion Kill Chains*. Lockheed Martin.
  <https://www.lockheedmartin.com/content/dam/lockheed-martin/rms/documents/cyber/LM-White-Paper-Intel-Driven-Defense.pdf>
- MITRE ATT&CK, Enterprise tactics and techniques: <https://attack.mitre.org/>
  ([T1498 Network Denial of Service](https://attack.mitre.org/techniques/T1498/),
  [T1499 Endpoint Denial of Service](https://attack.mitre.org/techniques/T1499/),
  [T1557 Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/))
- RFC 4987, *TCP SYN Flooding Attacks and Common Mitigations*: <https://www.rfc-editor.org/rfc/rfc4987>
- Bernstein, D. J. 1996. *SYN cookies*. <https://cr.yp.to/syncookies.html>
- RFC 2827 (BCP 38), *Network Ingress Filtering*: <https://www.rfc-editor.org/rfc/rfc2827>
- CISA, 2014 (updated). *UDP-Based Amplification Attacks*, alert TA14-017A.
  <https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks>
- Rossow, C. 2014. Amplification hell: revisiting network protocols for DDoS abuse. *NDSS*.
  <https://www.ndss-symposium.org/ndss2014/programme/amplification-hell-revisiting-network-protocols-ddos-abuse/>
- Antonakakis, M. et al. 2017. Understanding the Mirai botnet. *USENIX Security Symposium*.
  <https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis>
- Sharafaldin, I., Lashkari, A. H., Hakak, S. & Ghorbani, A. A. 2019. Developing realistic
  distributed denial of service (DDoS) attack dataset and taxonomy. *International Carnahan Conference
  on Security Technology (ICCST)*. Dataset: <https://www.unb.ca/cic/datasets/ddos-2019.html>
- Linux kernel documentation, *IP sysctl* (`tcp_syncookies`, `tcp_synack_retries`):
  <https://docs.kernel.org/networking/ip-sysctl.html>
