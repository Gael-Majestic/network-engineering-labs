# Lab 2 — VLSM planning

**Code:** [`src/netlabs/vlsm.py`](../src/netlabs/vlsm.py) · **Standard:** RFC 4632

## The problem

You receive one block, for example `10.20.0.0/22` (1,024 addresses), and must give each segment
of a site its own subnet: 300 staff, 200 students, 50 servers, 20 printers and two WAN links.
Equal-sized subnets would waste most of the block; variable-length subnet masks (VLSM) give each
segment just what it needs.

## The method

1. For each segment, find the longest prefix whose usable hosts cover the need
   (300 hosts → /23 gives 510; 50 hosts → /26 gives 62; a WAN link → /30, or /31 with `--p2p`).
2. Sort the segments from largest to smallest.
3. Place the subnets one after another from the start of the block.

Every block size is a power of two. Because the blocks arrive in decreasing size, each new block
starts at an address that is already a multiple of its own size, which is the alignment rule a
subnet must obey. The planner still aligns explicitly, and the tests check alignment and that no
two subnets overlap.

## Try it

```bash
netlabs vlsm 10.20.0.0/22 --need Staff=300 Students=200 Servers=50 Printers=20 WAN-1=2 WAN-2=2
netlabs vlsm 10.20.0.0/22 --need Staff=300 Students=200 Servers=50 Printers=20 WAN-1=2 WAN-2=2 --p2p
netlabs vlsm 192.168.0.0/24 --need A=200 B=100     # too small: the error says how much is needed
```

## Exercises

1. Plan the same site from smallest to largest by hand. Where does alignment force a gap?
2. Add a `--growth 25` option that reserves 25% more hosts for each segment.
3. Return the unallocated space as a summarised list of free prefixes (reuse `summarize`).

## Official references

- RFC 4632, *Classless Inter-domain Routing (CIDR)*: <https://www.rfc-editor.org/rfc/rfc4632>
- RFC 3021, *Using 31-Bit Prefixes on IPv4 Point-to-Point Links*: <https://www.rfc-editor.org/rfc/rfc3021>
