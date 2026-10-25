# Lecture 5 · DNS

## Learning goals

By the end of this lecture you can:

1. explain why DNS exists and how its **hierarchy** and **delegation** work;
2. distinguish **stub**, **recursive** and **authoritative** servers, and follow an **iterative
   resolution** from the root;
3. use the common **record types** (A, AAAA, CNAME, MX, NS, TXT, PTR, SOA);
4. explain **TTLs and caching**, including negative caching, and plan a DNS change;
5. read a DNS message on the wire, and name DNS's security problems and their fixes.

## 1. What DNS is for

People remember names; IP routes addresses. The **Domain Name System** (RFC 1034, RFC 1035) maps
one to the other, and much more: mail servers, service locations, ownership proofs. It is a
**distributed database**: no server holds all names. Each organisation runs (or rents) the servers
for its own part of the name space, and caching keeps the whole thing fast. Almost every connection
starts with a DNS lookup, which is why "it's always DNS" is an operations joke with a lot of truth.

## 2. The hierarchy

Names are read right to left: `www.example.com.` sits under `example`, under `com`, under the
**root** (the final dot, usually omitted). Each level **delegates** a sub-tree, a **zone**, to name
servers that are **authoritative** for it:

```mermaid
flowchart TD
    root["root (.)<br/>13 named server sets, a.root-servers.net ... m."] --> com["com.<br/>TLD servers (Verisign)"]
    root --> za["za.<br/>TLD servers"]
    com --> example["example.com.<br/>authoritative: ns1.example.com"]
    za --> ac["ac.za."]
    example --> www["www.example.com. CNAME example.com."]
```

The root has 13 server *names*, but each is hundreds of machines worldwide reached by **anycast**
(the same address announced from many places; the nearest answers).

## 3. Who asks whom

- The **stub resolver** in your operating system asks one configured **recursive resolver** (your
  ISP's, the company's, or a public one such as 1.1.1.1 or 8.8.8.8) and waits for a final answer.
- The **recursive resolver** does the work: starting from the root, it follows **referrals** ("I don't
  know, ask these servers") down the tree until an **authoritative server** gives the answer, then
  caches everything it learned.

### Example 2 (run it first): iterative resolution and caching

[`examples/resolver.py`](examples/resolver.py) simulates a recursive resolver:

```console
1. Cold cache, t = 0 s
  ask root         www.example.com.   -> NS tld-com (TTL 172800)
  ask tld-com      www.example.com.   -> NS ns1-example (TTL 172800)
  ask ns1-example  www.example.com.   -> CNAME example.com. (TTL 3600)
  ask ns1-example  example.com.       -> A 93.184.215.14 (TTL 300)
  => 93.184.215.14  (4 upstream queries)

2. Same name again, t = 60 s
  => 93.184.215.14  (0 upstream queries)

3. t = 400 s: the A record (TTL 300) has expired
  cache            www.example.com.   -> CNAME example.com.
  ask ns1-example  example.com.       -> A 93.184.215.14 (TTL 300)
  => 93.184.215.14  (1 upstream queries)

4. A typo: a name that does not exist
  ask ns1-example  wwww.example.com.  -> NXDOMAIN (TTL 900)
5. The typo again
  => None  (0 upstream queries)
```

## 4. Records

| Type | Maps | Example |
|---|---|---|
| **A** / **AAAA** | name → IPv4 / IPv6 address | `example.com. A 93.184.215.14` |
| **CNAME** | alias → canonical name (not allowed at the zone apex, nor next to other records) | `www CNAME example.com.` |
| **MX** | domain → mail servers, with priorities | `example.com. MX 10 mail.example.com.` |
| **NS** | zone → its authoritative servers (delegation) | `example.com. NS ns1.example.com.` |
| **TXT** | name → free text: SPF, DKIM, DMARC, domain-ownership checks | `"v=spf1 include:_spf.google.com -all"` |
| **PTR** | address → name (reverse DNS, under `in-addr.arpa` / `ip6.arpa`) | `14.215.184.93.in-addr.arpa. PTR ...` |
| **SOA** | zone metadata: primary server, serial number, timers, negative-cache TTL | one per zone |
| **SRV** | service → host and port | `_sip._tcp.example.com. SRV 10 5 5060 sip.example.com.` |

## 5. TTLs and caching

Every record has a **TTL** (time to live) in seconds: how long resolvers may cache it. Long TTLs
mean fewer queries and resilience when authoritative servers are unreachable; short TTLs mean
changes take effect quickly. NS records for big zones are cached for days, which is why, in the
example, the expired address record is fetched directly from `ns1` without going back to the root.
Answers that a name does **not** exist (NXDOMAIN) are cached too, for the time in the zone's SOA
(RFC 2308).

**Planning a change** (moving a website to a new IP): lower the record's TTL (say from 86,400 s to
300 s) at least one old TTL *before* the change, make the change, then raise the TTL again. "DNS
propagation" is nothing more than caches expiring.

## 6. On the wire

DNS normally uses **UDP port 53**: one request datagram, one response datagram. A message has a
12-byte header (ID, flags, counts), the question, and answer, authority and additional sections.
Names are encoded as length-prefixed labels, and repeated names are replaced by a 2-byte
**compression pointer**. Large responses (DNSSEC, many records) use **EDNS(0)** for bigger UDP
messages, or fall back to **TCP port 53**; zone transfers between servers always use TCP.

### Example 1: a query and an answer, byte by byte

[`examples/dns_wire_format.py`](examples/dns_wire_format.py)

```console
Query (29 bytes): 1a 2b 01 00 00 01 00 00 00 00 00 00 07 65 78 61 6d 70 6c 65 03 63 6f 6d 00 00 01 00 01
  1a 2b        ID, chosen by the client to match the answer
  01 00        flags: standard query, recursion desired
  07 'example' 03 'com' 00   the name, as length-prefixed labels
  00 01 00 01  QTYPE A, QCLASS IN
Identical to the DNS query in the repository's sample capture: True

Answer (45 bytes): ... c0 0c 00 01 00 01 00 00 0e 10 00 04 5d b8 d7 0e
  parsed: {'id': 6699, 'response': True, 'rcode': 0, 'question': 'example.com',
           'answers': [('example.com', 1, 3600, '93.184.215.14')]}
```

## 7. Security

Classic DNS is unauthenticated and unencrypted:

- **Cache poisoning**: an attacker races the real answer with forged responses; if one matches the
  query ID and port, the resolver caches a lie for the whole TTL (the 2008 Kaminsky attack).
  Defences: random IDs *and* random source ports, and above all **DNSSEC** (RFC 4033), which signs
  records so resolvers can verify them up the chain of trust to the root.
- **Privacy**: anyone on the path sees which names you look up. **DNS over TLS** (DoT, RFC 7858, port
  853) and **DNS over HTTPS** (DoH, RFC 8484) encrypt the stub-to-resolver hop.
- **Amplification DDoS**: small spoofed queries producing large answers flood a victim; open
  resolvers must not answer the whole internet.
- **Operations**: expired domains, dangling CNAMEs pointing at deleted cloud resources (subdomain
  takeover), and wrong TTLs cause real outages and breaches.

Troubleshooting tools: `nslookup`, `dig` (e.g. `dig +trace www.example.com` performs the iterative
walk from the root), and `Resolve-DnsName` in PowerShell.

## Key takeaways

- DNS is a hierarchical, delegated, cached database: root → TLD → authoritative.
- Your resolver walks the hierarchy for you and caches every answer for its TTL.
- Know the record types: A, AAAA, CNAME, MX, NS, TXT, PTR, SOA.
- Lower TTLs before a change; "propagation" is caches expiring.
- DNS uses UDP 53 (TCP for large answers and transfers); DNSSEC adds authenticity, DoT/DoH add privacy.

## Exercises

1. Run `dig +trace www.wikipedia.org` (or `nslookup -type=NS org.` then follow the referrals by hand).
   Which servers answered at each level?
2. In `resolver.py`, add an MX record for `example.com` and a lookup for it. How many queries does it
   cost after the first lookup of `www.example.com`?
3. Change `dns_wire_format.py` to ask for the AAAA record. Which bytes change?
4. A company moves its website and sees users reaching the old server for a day. What was the TTL,
   and what should they have done?
5. Why can a CNAME not be placed at `example.com.` itself? What do providers offer instead?

## References

- Mockapetris, P. 1987. *Domain Names – Concepts and Facilities*. RFC 1034.
  <https://www.rfc-editor.org/rfc/rfc1034>
- Mockapetris, P. 1987. *Domain Names – Implementation and Specification*. RFC 1035.
  <https://www.rfc-editor.org/rfc/rfc1035>
- Andrews, M. 1998. *Negative Caching of DNS Queries (DNS NCACHE)*. RFC 2308.
  <https://www.rfc-editor.org/rfc/rfc2308>
- Hoffman, P., Sullivan, A. & Fujiwara, K. 2019. *DNS Terminology*. RFC 8499.
  <https://www.rfc-editor.org/rfc/rfc8499>
- Arends, R. et al. 2005. *DNS Security Introduction and Requirements*. RFC 4033.
  <https://www.rfc-editor.org/rfc/rfc4033>
- Damas, J., Graff, M. & Vixie, P. 2013. *Extension Mechanisms for DNS (EDNS(0))*. RFC 6891.
  <https://www.rfc-editor.org/rfc/rfc6891>
- Hu, Z. et al. 2016. *Specification for DNS over Transport Layer Security (TLS)*. RFC 7858.
  <https://www.rfc-editor.org/rfc/rfc7858>
- Hoffman, P. & McManus, P. 2018. *DNS Queries over HTTPS (DoH)*. RFC 8484.
  <https://www.rfc-editor.org/rfc/rfc8484>
- IANA: [Root servers](https://www.iana.org/domains/root/servers).

[Course index](../README.md) · Previous: [Lecture 4](../04-tcp-and-udp/README.md) ·
Next: [Lecture 6 · Troubleshooting and security](../06-troubleshooting-and-security/README.md)
