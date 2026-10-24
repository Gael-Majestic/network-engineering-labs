# Lab 1 — Subnetting

**Code:** [`src/netlabs/subnet.py`](../src/netlabs/subnet.py) · **Standards:** RFC 950, RFC 4632, RFC 3021

## The idea

An IPv4 address is a 32-bit number. A prefix length `/n` splits it into a *network* part (the
first `n` bits) and a *host* part (the remaining `32 − n` bits). Everything a subnet calculator
shows follows from three bit operations:

| Value | Operation | Example for 192.168.10.77/26 |
|---|---|---|
| mask | `n` ones followed by zeros | 255.255.255.192 |
| network address | `address AND mask` | 192.168.10.64 |
| broadcast address | `network OR (NOT mask)` | 192.168.10.127 |
| wildcard (ACLs, OSPF) | `NOT mask` | 0.0.0.63 |

A subnet holds `2^(32−n)` addresses. Normally the first (network) and last (broadcast) are
reserved, so `2^(32−n) − 2` are usable. Two exceptions:

- **/31** on point-to-point links: both addresses are usable, because a link with two ends needs
  no broadcast (RFC 3021).
- **/32** is a single host, used for loopbacks and host routes.

## Route summarisation

Two networks of the same length can be merged when they are the two halves of the same, one-bit
shorter network: `172.16.0.0/24` and `172.16.1.0/24` become `172.16.0.0/23`. Repeating the merge
gives the shortest list of prefixes that covers exactly the same addresses (RFC 4632, section 3).
`summarize()` does this and is checked against `ipaddress.collapse_addresses`.

## Try it

```bash
netlabs subnet 10.0.0.0 255.255.252.0
netlabs subnet 172.16.0.0/22 --split 24
netlabs summarize 192.168.0.0/24 192.168.1.0/24 192.168.3.0/24
```

## Exercises

1. Why can `192.168.1.0/23` not exist? (Hint: check the host bits.) What does `Subnet.parse`
   report for it?
2. Summarise `10.1.4.0/24`, `10.1.5.0/24`, `10.1.6.0/24` and `10.1.7.0/24` by hand, then check.
3. Add a `Subnet.hosts()` generator that yields every usable address, and test it against
   `ipaddress.ip_network(...).hosts()` (note how the standard library treats /31 and /32).

## Official references

- RFC 950, *Internet Standard Subnetting Procedure*: <https://www.rfc-editor.org/rfc/rfc950>
- RFC 4632, *Classless Inter-domain Routing (CIDR)*: <https://www.rfc-editor.org/rfc/rfc4632>
- RFC 3021, *Using 31-Bit Prefixes on IPv4 Point-to-Point Links*: <https://www.rfc-editor.org/rfc/rfc3021>
- Python `ipaddress` documentation: <https://docs.python.org/3/library/ipaddress.html>
