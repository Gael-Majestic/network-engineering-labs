# Lecture 4 · TCP and UDP

## Learning goals

By the end of this lecture you can:

1. explain what the transport layer adds to IP, and what **ports** and **sockets** are;
2. choose between **TCP** and **UDP** for an application, and explain where **QUIC** fits;
3. follow a TCP connection in a capture: **three-way handshake**, data, **FIN** and **RST**;
4. explain TCP **reliability** (sequence numbers, acknowledgements, retransmission) and **flow
   control** (the receive window);
5. explain **congestion control** and the **bandwidth-delay product**, and diagnose a slow transfer.

## 1. The transport layer

IP delivers packets between *hosts*, with no promises: packets can be lost, duplicated, reordered or
delayed. The transport layer delivers data between *programs* and decides how much of IP's
unreliability to hide.

A **port** (16 bits) identifies a program on a host. Servers listen on **well-known ports** (22 SSH,
53 DNS, 80 HTTP, 443 HTTPS, 3389 RDP); clients use temporary **ephemeral ports** (49152–65535 by
default on Windows, 32768–60999 on Linux). A connection is identified by the **5-tuple**: protocol,
source IP, source port, destination IP, destination port. That is why the same browser can open
many connections to the same server, and why NAT (lecture 2) rewrites ports.

| | TCP (RFC 9293) | UDP (RFC 768) |
|---|---|---|
| Connection | set up with a handshake, torn down explicitly | none: each datagram stands alone |
| Delivery | reliable, in order, no duplicates | best effort: may be lost, reordered, duplicated |
| Flow and congestion control | yes | no (the application must be careful) |
| Message boundaries | none: a byte stream | kept: one send = one datagram |
| Header | 20–60 bytes | 8 bytes |
| Used by | HTTP/1.1 and HTTP/2, SSH, SMTP, databases | DNS, DHCP, NTP, VoIP and video calls, games, QUIC |

**QUIC** (RFC 9000), the transport of **HTTP/3**, runs over UDP but provides TCP-like reliability
and congestion control in user space, with TLS 1.3 built in, faster connection set-up, and no
head-of-line blocking between streams. A large share of web traffic now uses it.

## 2. A TCP connection, packet by packet

```mermaid
sequenceDiagram
    participant C as Client :50000
    participant S as Server :80
    C->>S: SYN (seq = x)
    S->>C: SYN, ACK (seq = y, ack = x+1)
    C->>S: ACK (ack = y+1)
    C->>S: data (request)
    S->>C: data (response) + ACK
    C->>S: FIN
    S->>C: FIN, ACK
    C->>S: ACK
```

The **handshake** agrees on initial sequence numbers in both directions (random, to resist
spoofing) and exchanges options: the **MSS**, **window scale** and **SACK** permission. Each side
closes its own direction with **FIN**; the side that closes first waits in **TIME_WAIT** (twice the
maximum segment lifetime) so that late packets of the old connection cannot be mistaken for a new
one. **RST** aborts a connection at once, and is also the answer to a SYN for a port where nothing
listens.

### Example 1: reading a capture

[`examples/tcp_handshake.py`](examples/tcp_handshake.py) writes a small capture and reads it back
with the repository's pcap reader:

```console
   time  direction  proto ports         flags      payload
  1.000  ->         TCP   50000>80      SYN              0
  1.010  <-         TCP   80>50000      SYN,ACK          0
  1.011  ->         TCP   50000>80      ACK              0
  1.012  ->         TCP   50000>80      PSH,ACK         33
  1.030  <-         TCP   80>50000      PSH,ACK         40
  1.031  ->         TCP   50000>80      FIN,ACK          0
  1.040  <-         TCP   80>50000      FIN,ACK          0
  1.041  ->         TCP   50000>80      ACK              0
  5.000  ->         TCP   50000>80      SYN              0
  5.010  <-         TCP   80>50000      RST,ACK          0
  6.000  ->         TCP   50001>80      SYN              0
  7.000  ->         UDP   53000>53                      29
  7.020  <-         UDP   53>53000                      45
```

Reading captures is a core troubleshooting skill. Here: a SYN answered by **RST** means "reachable,
but nothing listens on that port"; a SYN with **no answer** (at 6.000) usually means a firewall drops
it, or the host is down. The time from SYN to SYN-ACK is a clean measurement of the network round
trip, without server processing time.

## 3. Reliability and flow control

TCP numbers every **byte** it sends. The receiver acknowledges the next byte it expects
(*cumulative ACK*), and the sender retransmits data that is not acknowledged within the
**retransmission timeout** (RTO), computed from measured round-trip times (RFC 6298). Three
**duplicate ACKs** for the same byte signal that one segment was lost while later ones arrived, and
trigger a **fast retransmit** without waiting for the timeout. **SACK** (selective acknowledgement)
tells the sender exactly which blocks arrived.

**Flow control** protects the *receiver*: every segment announces the **receive window**, how many
more bytes the receiver can buffer. A window of zero pauses the sender. In a capture, "TCP ZeroWindow"
points at a slow receiving application, not at the network.

## 4. Congestion control

**Congestion control** protects the *network*. In 1986 the internet suffered "congestion collapse":
throughput fell a thousandfold because senders retransmitted into full queues. Van Jacobson's fix
(1988), standardised in RFC 5681, makes each sender keep a **congestion window** (`cwnd`) and send
at most min(cwnd, receive window) bytes per round trip:

- **slow start**: start small and double cwnd every round trip, until a threshold (`ssthresh`);
- **congestion avoidance**: then grow by one segment per round trip (additive increase);
- on **loss**, treat it as congestion: halve the window after duplicate ACKs (multiplicative
  decrease), or restart from one segment after a timeout.

### Example 2: the sawtooth, and why the window matters

[`examples/congestion_control.py`](examples/congestion_control.py)

```console
  RTT  5  cwnd  16  slow start  ################
  RTT  6  cwnd  32  avoidance   ################################
  RTT 11  cwnd  37  avoidance   #####################################  <- 3 dup ACKs
  RTT 12  cwnd  18  avoidance   ##################
  RTT 22  cwnd  28  avoidance   ############################  <- timeout
  RTT 23  cwnd   1  slow start  #

2. Bandwidth-delay product
   100 Mbit/s x 50 ms = 625,000 bytes must be in flight to fill the link
   with a 64 KiB window the sender can reach only 10.5 Mbit/s
   window scale factor 4 (x16) allows 1,048,560 bytes
```

Practical consequences:

- Throughput ≤ window / RTT. A single TCP connection over a long path is limited by its window and
  by loss, whatever the link speed. **Window scaling** (RFC 7323) must be negotiated in the SYNs;
  middleboxes that strip it cause mysteriously slow transfers.
- Packet loss hurts far more than its percentage suggests, because every loss halves the window.
- Modern stacks use other algorithms: **CUBIC** (the Linux and Windows default) grows faster on
  high-bandwidth paths, and **BBR** (Google) models bandwidth and delay instead of reacting to loss.

## Key takeaways

- Ports identify programs; the 5-tuple identifies a connection.
- TCP gives a reliable, ordered byte stream with flow and congestion control; UDP gives bare
  datagrams; QUIC rebuilds TCP's guarantees on top of UDP.
- Handshake: SYN, SYN-ACK, ACK. RST = nothing listening (or an abort); silence = filtered or down.
- Flow control protects the receiver (receive window); congestion control protects the network
  (cwnd: slow start, additive increase, multiplicative decrease).
- To fill a path you need bandwidth × RTT bytes in flight.

## Exercises

1. Run `netlabs sample sample.pcap` and open the file in Wireshark. Find the handshake, the
   payloads, the RST and the DNS exchange. Use *Statistics → Conversations*.
2. On your own machine, run `netstat -an` (or `ss -tan`). Find connections in `ESTABLISHED`,
   `LISTEN` and `TIME_WAIT`, and explain each state.
3. In `congestion_control.py`, set `ssthresh=8`. How many round trips does it take to reach a
   window of 32 segments? What does that mean for short web requests?
4. A file transfer between Cape Town and London (RTT 160 ms) over a 1 Gbit/s link reaches only
   3 Mbit/s. List three possible causes and how you would tell them apart in a capture.
5. Why do video calls use UDP rather than TCP? What does the application have to do itself?

## References

- Eddy, W. (ed.) 2022. *Transmission Control Protocol (TCP)*. RFC 9293. <https://www.rfc-editor.org/rfc/rfc9293>
- Postel, J. 1980. *User Datagram Protocol*. RFC 768. <https://www.rfc-editor.org/rfc/rfc768>
- Allman, M., Paxson, V. & Blanton, E. 2009. *TCP Congestion Control*. RFC 5681.
  <https://www.rfc-editor.org/rfc/rfc5681>
- Paxson, V. et al. 2011. *Computing TCP's Retransmission Timer*. RFC 6298.
  <https://www.rfc-editor.org/rfc/rfc6298>
- Borman, D. et al. 2014. *TCP Extensions for High Performance*. RFC 7323 (window scaling).
  <https://www.rfc-editor.org/rfc/rfc7323>
- Iyengar, J. & Thomson, M. (eds) 2021. *QUIC: A UDP-Based Multiplexed and Secure Transport*.
  RFC 9000. <https://www.rfc-editor.org/rfc/rfc9000>
- Jacobson, V. 1988. Congestion avoidance and control. *SIGCOMM '88*: 314–329.
  <https://doi.org/10.1145/52324.52356>
- Cotton, M. et al. 2011. *IANA Procedures for the Management of the Service Name and Transport
  Protocol Port Number Registry*. RFC 6335. <https://www.rfc-editor.org/rfc/rfc6335>
- Wireshark User's Guide: [TCP analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html).

[Course index](../README.md) · Previous: [Lecture 3](../03-routing/README.md) ·
Next: [Lecture 5 · DNS](../05-dns/README.md)
