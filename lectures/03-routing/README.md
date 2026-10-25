# Lecture 3 · Routing

## Learning goals

By the end of this lecture you can:

1. explain how a router forwards a packet using **longest prefix match**;
2. distinguish the **routing table** (what the router knows) from forwarding, and explain
   **administrative distance** and **metrics**;
3. compare **static** and **dynamic** routing;
4. explain how **link-state** (OSPF) and **distance-vector** (RIP) protocols work, and why distance
   vector can **count to infinity**;
5. explain what **BGP** does differently, and why the internet runs on it.

## 1. What a router does

A router connects networks. For each packet it receives it:

1. checks and decrements the **TTL** (IPv4) / hop limit (IPv6); at zero it drops the packet and
   sends an ICMP "time exceeded" (this is how traceroute works, lecture 6);
2. looks the destination address up in its **forwarding table** to find the outgoing interface and
   the **next hop**;
3. rewrites the Ethernet header for the next link (new source and destination MAC, lecture 1) and
   recomputes the IPv4 header checksum;
4. sends the frame. The IP source and destination addresses are not changed (unless NAT is
   configured, lecture 2).

Routers forward each packet independently: two packets of the same download may take different
paths.

## 2. Longest prefix match

A table usually holds several routes that cover the same address: a default route, a summary, a
specific subnet. The rule is **the longest (most specific) matching prefix wins** (RFC 1812). The
**default route** `0.0.0.0/0` (or `::/0`) matches everything with length 0, so it is the last resort.

### Example 1: longest prefix match and administrative distance

[`examples/longest_prefix_match.py`](examples/longest_prefix_match.py)

```console
Forwarding table (after administrative distance chose between sources):
  0.0.0.0/0        via ISP 196.21.45.1          [static, AD 1]
  10.0.0.0/8       via core 10.255.0.1          [OSPF, AD 110]
  10.1.0.0/16      via branch-A 10.255.1.1      [OSPF, AD 110]
  10.1.2.0/24      via lab 10.255.2.1           [OSPF, AD 110]
  10.1.2.128/25    via connected Gi0/2          [connected, AD 0]

destination     matching prefixes                                               chosen
10.1.2.200      0.0.0.0/0, 10.0.0.0/8, 10.1.0.0/16, 10.1.2.0/24, 10.1.2.128/25  10.1.2.128/25 -> connected Gi0/2
10.1.99.1       0.0.0.0/0, 10.0.0.0/8, 10.1.0.0/16                              10.1.0.0/16 -> branch-A 10.255.1.1
8.8.8.8         0.0.0.0/0                                                       0.0.0.0/0 -> ISP 196.21.45.1
```

Hardware routers do this lookup at line rate for hundreds of thousands of prefixes using tries and
**TCAM** memory; the full IPv4 internet table holds well over 900,000 prefixes.

## 3. Where routes come from

| Source | How | Use |
|---|---|---|
| **Connected** | the router's own interface subnets | always present |
| **Static** | typed in by an engineer | small networks, default routes, stub sites, backups |
| **Dynamic** | learned from neighbours by a routing protocol | anything that changes or is larger than a few routers |

When several sources offer the **same prefix**, the router trusts the one with the lowest
**administrative distance** (Cisco defaults: connected 0, static 1, eBGP 20, OSPF 110, RIP 120,
iBGP 200). *Within* one protocol, the route with the lowest **metric** wins (OSPF: cost based on
bandwidth; RIP: hop count). Then longest prefix match decides between *different* prefixes at
forwarding time. Keep the three steps apart: it is a classic interview question.

## 4. Interior protocols: distance vector and link state

**Distance vector** (RIP, RFC 2453): each router tells its neighbours "here are the networks I can
reach and how far". A router adopts the best offer (Bellman-Ford) and passes it on. Simple, but each
router knows only what its neighbours *say*, so bad news spreads slowly: after a failure, two routers
can keep advertising the dead route to each other, each adding one to the metric, until it reaches
**infinity** (16 in RIP). Fixes: **split horizon** (never advertise a route back to the neighbour
you learned it from), **poison reverse** (advertise it back as unreachable), triggered updates and
hold-down timers.

**Link state** (OSPF, RFC 2328; IS-IS): each router floods a description of its own links to every
router in the area. Every router then holds the **same map** (the link-state database) and runs
**Dijkstra's shortest-path algorithm** from itself. A failure is flooded within milliseconds and
everyone recomputes: fast convergence and no counting to infinity, at the cost of more memory and
CPU. OSPF scales with **areas** (area 0 is the backbone) and summarisation at area borders.

### Example 2: link state reroutes, distance vector counts to infinity

[`examples/routing_protocols.py`](examples/routing_protocols.py) uses the repository's
[`routing.py`](../../src/netlabs/routing.py):

```console
1. Link state on the campus network: R1's forwarding table
   to R4: next hop R2, cost 3
   path R1 -> R4: R1 - R2 - R3 - R4 (avoids the direct link of cost 10)
   R3-R4 fails; every router recomputes from the new map: R1 - R2 - R3 - R5 - R4

2. Distance vector on A - B - C, then the B-C link fails
   plain distance vector:  14 rounds of updates before C is declared unreachable (metric 16)
   with split horizon:     1 round(s)
```

With RIP's 30-second update timer, 14 rounds would mean minutes of looping traffic. See
[`docs/04-routing.md`](../../docs/04-routing.md) for the algorithms step by step.

## 5. BGP: routing between organisations

Inside one organisation (an **autonomous system**, AS), an interior protocol finds the *shortest*
path. Between the roughly 75,000 ASes of the internet, the question is different: which paths are
we *allowed* and *willing* to use, given business relationships? **BGP** (RFC 4271) is a
**path-vector** protocol: each route carries the list of ASes it has crossed (the AS_PATH), which
prevents loops, and operators choose routes by **policy** (local preference, AS path length, MED,
communities) rather than by a single metric.

BGP runs over TCP port 179 between configured neighbours. Because it trusts what neighbours
announce, mistakes and attacks propagate: a router announcing someone else's prefix (a **route
leak** or **hijack**) can divert traffic for large parts of the internet. **RPKI** (route origin
validation) lets networks reject announcements from ASes not authorised to originate a prefix.

## Key takeaways

- Routers decrement the TTL, look up the destination, and rewrite the layer 2 header at every hop.
- **Longest prefix match** decides between overlapping routes; table order is irrelevant.
- **Administrative distance** chooses between sources for the same prefix; the **metric** chooses
  within a protocol.
- Distance vector is simple but can count to infinity; split horizon and poison reverse help.
- Link state gives every router the same map and fast convergence; OSPF is the usual enterprise IGP.
- BGP is a policy-driven path-vector protocol between autonomous systems; it is the internet's glue.

## Exercises

1. Add a static route `10.1.0.0/16` via `10.255.7.1` to example 1. Which destinations change next
   hop, and why?
2. Using `netlabs linkstate examples/campus.json` (see the repository README), find R5's next hop to
   R1. Then raise the R2-R3 cost to 5 and predict the new path before running it.
3. In `routing_protocols.py`, enable `poison_reverse=True` instead of split horizon. How many
   rounds now?
4. Why does split horizon not prevent counting to infinity in a triangle of three routers? (Hint:
   draw a loop of three.)
5. Explain why the internet does not use OSPF between ISPs.

## References

- Baker, F. (ed.) 1995. *Requirements for IP Version 4 Routers*. RFC 1812, section 5.2.4.3 (longest
  match). <https://www.rfc-editor.org/rfc/rfc1812>
- Moy, J. 1998. *OSPF Version 2*. RFC 2328. <https://www.rfc-editor.org/rfc/rfc2328>
- Malkin, G. 1998. *RIP Version 2*. RFC 2453. <https://www.rfc-editor.org/rfc/rfc2453>
- Rekhter, Y., Li, T. & Hares, S. (eds) 2006. *A Border Gateway Protocol 4 (BGP-4)*. RFC 4271.
  <https://www.rfc-editor.org/rfc/rfc4271>
- Lepinski, M. & Kent, S. 2012. *An Infrastructure to Support Secure Internet Routing*. RFC 6480
  (RPKI). <https://www.rfc-editor.org/rfc/rfc6480>
- Dijkstra, E.W. 1959. A note on two problems in connexion with graphs. *Numerische Mathematik*,
  1: 269–271. <https://doi.org/10.1007/BF01386390>
- Cisco: [What is administrative distance?](https://www.cisco.com/c/en/us/support/docs/ip/border-gateway-protocol-bgp/15986-admin-distance.html)

[Course index](../README.md) · Previous: [Lecture 2](../02-ip-addressing/README.md) ·
Next: [Lecture 4 · TCP and UDP](../04-tcp-and-udp/README.md)
