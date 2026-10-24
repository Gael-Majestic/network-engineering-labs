# Lab 3 — Packets and flows

**Code:** [`pcap.py`](../src/netlabs/pcap.py), [`flows.py`](../src/netlabs/flows.py) ·
**Standards:** pcap-savefile(5), RFC 791, RFC 8200, RFC 9293, RFC 768, RFC 1071

## Reading a capture

A classic pcap file is a 24-byte global header followed by records. Each record has a 16-byte
header (timestamp seconds, microseconds or nanoseconds, captured length, original length) and the
frame bytes. The magic number at the start tells the reader the byte order and the timestamp
precision; the *link type* says what the frame starts with (1 = Ethernet, 101 = raw IP).

From an Ethernet frame the parser:

1. reads the EtherType, stepping over 802.1Q/802.1ad VLAN tags (4 bytes each);
2. parses the IPv4 header (length from the IHL field; fragments with a non-zero offset carry no
   ports and are counted as skipped) or the fixed 40-byte IPv6 header;
3. parses TCP (ports, flags, window, data offset) or UDP (ports, length).

`ipv4_checksum()` implements the Internet checksum of RFC 1071: the one's-complement of the
one's-complement sum of 16-bit words. A header that includes its own correct checksum sums to zero,
which is how receivers verify it.

## From packets to flows

A flow is one conversation, identified by the 5-tuple in either direction. The first packet sets
the forward direction. The hard part is deciding where a flow **ends**:

| Event | Rule here | Why |
|---|---|---|
| RST from either side | the flow is closed | RFC 9293: a reset aborts the connection |
| FIN from **both** sides | the flow is closed | one FIN only half-closes; the other side may still send |
| packet after close, no SYN | stays in the closed flow | the last ACK belongs to the connection it acknowledges |
| SYN after close | starts a new flow | a new connection may reuse the same ports |
| no packet for `idle_timeout` | new flow | the conversation went quiet |
| flow older than `active_timeout` | new flow | bounds very long flows, as flow exporters do |

Ending a flow at the first FIN, as some tools do, turns the remaining packets of the connection
into extra, artificial flows. Engelen, Rimmer and Joosen (2021) found this in a widely used
intrusion-detection dataset, where such records made up a quarter of all flows.

## Try it

```bash
netlabs sample sample.pcap
netlabs flows sample.pcap
netlabs flows sample.pcap -o flows.csv --idle-timeout 30
netlabs flows your-own-capture.pcap      # from tcpdump -w or Wireshark (save as pcap, not pcapng)
```

## Exercises

1. Capture a page load with `tcpdump -w web.pcap` and count how many flows one page opens.
2. Add reassembly of IPv4 fragments so that a fragmented UDP datagram is counted once.
3. Add a feature: the time from SYN to SYN-ACK (a rough round-trip time per connection).

## Official references

- *pcap-savefile(5)*: <https://www.tcpdump.org/manpages/pcap-savefile.5.html>
- *Link-layer header types*: <https://www.tcpdump.org/linktypes.html>
- RFC 791, *Internet Protocol*: <https://www.rfc-editor.org/rfc/rfc791>
- RFC 8200, *IPv6 Specification*: <https://www.rfc-editor.org/rfc/rfc8200>
- RFC 9293, *Transmission Control Protocol*: <https://www.rfc-editor.org/rfc/rfc9293>
- RFC 768, *User Datagram Protocol*: <https://www.rfc-editor.org/rfc/rfc768>
- RFC 1071, *Computing the Internet Checksum*: <https://www.rfc-editor.org/rfc/rfc1071>
- Python `struct` documentation: <https://docs.python.org/3/library/struct.html>
