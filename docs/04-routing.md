# Lab 4 — Routing algorithms

**Code:** [`src/netlabs/routing.py`](../src/netlabs/routing.py) · **Standards:** RFC 2328 (OSPFv2), RFC 2453 (RIPv2)

## Link state: everyone knows the map

In a link-state protocol such as OSPF, every router floods its links to all others, so each
router holds the same map of the network. Each one then runs Dijkstra's shortest-path algorithm
with itself as the root (RFC 2328, section 16) and installs, for every destination, the first hop
of the shortest path.

```text
$ netlabs linkstate examples/campus.json --router R1
destination  next hop  cost
R4           R2        3          # R1-R2-R3-R4 (1+1+1) beats the direct R1-R4 link (10)
```

## Distance vector: rumours from neighbours

In RIP, a router knows only what its neighbours tell it: "I can reach X at cost c". It adds the
cost of the link to that neighbour and keeps the best offer (the Bellman-Ford update). The
simulator here is synchronous: in each round every router sends its vector, then every router
recomputes.

**Counting to infinity.** In the line `A - B - C`, A reaches C through B at cost 2. If the B–C
link fails, B no longer has a route to C, but A still advertises "C at cost 2". B believes it,
installs "C via A at cost 3", A then updates to 4, and so on. The route bounces between them until
the cost reaches 16, RIP's value for "unreachable":

```text
$ netlabs distvec examples/line.json --fail B-C
link B-C failed: re-converged in 14 rounds
```

**The fixes** (RFC 2453, section 3.4.3):

- *Split horizon*: never advertise a route back to the neighbour you learned it from.
- *Poison reverse*: advertise it back, but with cost 16, which cancels the wrong route at once.

Both converge in one round on the line topology. They do not solve every loop (larger rings can
still count to infinity), which is one reason link-state protocols dominate inside enterprises.

## Exercises

1. Build a ring of four routers, fail one link, and compare the three modes. Does split horizon
   still help?
2. Add equal-cost multipath: return all next hops whose paths tie for the best cost.
3. Add triggered updates: a router that changes its table sends at once instead of waiting.

## Official references

- RFC 2328, *OSPF Version 2*: <https://www.rfc-editor.org/rfc/rfc2328>
- RFC 2453, *RIP Version 2*: <https://www.rfc-editor.org/rfc/rfc2453>
- Python `heapq` documentation (the priority queue behind Dijkstra): <https://docs.python.org/3/library/heapq.html>
