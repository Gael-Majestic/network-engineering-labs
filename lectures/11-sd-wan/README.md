# Lecture 11 · SD-WAN

## Learning goals

By the end of this lecture you can:

1. explain the problem SD-WAN solves: connecting many branch offices to each other, to data centres
   and to the cloud, over a mix of transports;
2. describe the SD-WAN architecture: **edges**, an **overlay** of encrypted tunnels, and separate
   **orchestration**, **control** and **data** planes (lecture 10);
3. explain **application-aware path selection**: probes, SLA classes and why a "brownout" defeats
   traditional routing;
4. compare **hub-and-spoke**, **full-mesh** and **on-demand** overlay topologies;
5. place SD-WAN next to **SASE**, cloud on-ramps and the security it needs.

## 1. The wide-area problem

A company with fifty branches traditionally bought an **MPLS** VPN from a telecom provider: a private
network with predictable latency and loss, and an SLA from the provider. It is also expensive, slow
to install (weeks to months) and, with applications moving to SaaS and the cloud, often the wrong
shape: branch traffic to Microsoft 365 crossed the MPLS network to headquarters, went out through
the central firewall to the internet, and came back the same way.

Meanwhile broadband and LTE/5G became fast and cheap, but individually less predictable. **SD-WAN**
(software-defined WAN) uses all of them at once:

- every branch has an **edge** device (physical or virtual) connected to two or more **transports**
  (MPLS, broadband, LTE/5G, satellite);
- the edges build an **overlay** of encrypted tunnels (IPsec) across every transport, so the
  internet links are as private as the MPLS one;
- a central **controller** applies the ideas of lecture 10 to the WAN: policy is defined once and
  pushed to every edge, and traffic is steered per application according to the measured quality of
  each path.

## 2. Architecture

```mermaid
flowchart TB
    O[Orchestrator / manager<br>GUI and API: templates, policy, zero-touch provisioning] --> C[Controller<br>routes, keys, policy distribution]
    C --> E1[Edge: headquarters]
    C --> E2[Edge: branch Cape Town]
    C --> E3[Edge: branch Durban]
    E1 <-->|IPsec over MPLS| E2
    E1 <-->|IPsec over broadband| E2
    E1 <-->|IPsec over LTE| E3
    E2 -.->|direct internet breakout| SaaS[SaaS and cloud]
```

| Plane | Component | Job |
|---|---|---|
| Management | **orchestrator** | configuration templates, policy, monitoring; **zero-touch provisioning**: a new edge is shipped to a branch, plugged in, contacts the orchestrator over the internet and downloads its configuration |
| Control | **controller** | distributes routes (often with a BGP-like protocol such as Cisco OMP), tunnel keys and policy to the edges |
| Data | **edges** | encrypt, measure, and forward each packet on the path its policy chooses |

The edges keep forwarding if the controller is unreachable, using their last policy: as in lecture
10, the control plane is central but the data plane is not.

## 3. Application-aware path selection

Classic routing asks one question about a link: **up or down?** BFD or routing-protocol keepalives
detect a dead link in under a second. But the common WAN failure is a **brownout**: the link stays up
while loss, latency or jitter becomes bad enough to ruin a voice call. Routing keeps using it.

An SD-WAN edge instead:

1. sends **probes** (BFD-like packets) down every tunnel continuously and keeps a rolling average of
   **latency**, **jitter** and **loss** per path;
2. **identifies the application** of each flow (deep packet inspection, DNS, the first packets of the
   TLS handshake, or known address ranges of SaaS providers);
3. applies the application's **SLA class** and **preference**: use the first preferred transport that
   currently meets the SLA; if none does, use the best one available.

Typical SLA classes:

| Class | Latency | Jitter | Loss | Preferred transports |
|---|---|---|---|---|
| Voice and video | ≤ 150 ms | ≤ 30 ms | ≤ 1% | MPLS, broadband, LTE |
| Business applications | ≤ 250 ms | — | ≤ 2% | MPLS, broadband, LTE |
| Bulk (backups, updates) | best effort | — | ≤ 5% | broadband, MPLS (never the metered LTE) |

Edges can also **load-balance** flows across transports, **duplicate** voice packets over two paths,
or add **forward error correction** on a lossy link.

### Example 1: a brownout and an outage

[`examples/path_selection.py`](examples/path_selection.py) runs 100 seconds of probes on a branch with
three transports. MPLS browns out from 20 to 40 s (loss 3%, jitter 45 ms); the broadband cable is cut
from 60 to 80 s:

```console
Path changes made by the SD-WAN edge:
  t=21s  voice              MPLS -> broadband  (MPLS averages 52 ms, jitter 19 ms, loss 1.3%)
  t=23s  business app       MPLS -> broadband  (MPLS averages 65 ms, jitter 36 ms, loss 2.4%)
  t=41s  business app  broadband -> MPLS       (the preferred MPLS meets the SLA again)
  t=43s  voice         broadband -> MPLS       (the preferred MPLS meets the SLA again)
  t=60s  backup        broadband -> MPLS       (broadband averages 24 ms, jitter 6 ms, loss 20.3%)
  t=84s  backup             MPLS -> broadband  (the preferred broadband meets the SLA again)

Seconds (out of 100) each application spent on a path that broke its SLA:
  application    traditional  SD-WAN
  voice                   20       1
  business app            20       3
  backup                   0       0
```

The traditional router never saw the brownout: MPLS was "up" the whole time, and voice suffered for
20 seconds. It also sent the backups over the expensive MPLS link all day. The rolling window is a
trade-off: a shorter window reacts faster but can **flap** between paths on a single bad probe, so
real edges add hold-down timers before moving traffic back.

## 4. Overlay topologies

Tunnels form between **compatible** transports: MPLS is a private network, so an MPLS interface can
reach only other MPLS interfaces, while broadband and LTE are both on the internet and can reach each
other. (Vendors call these labels *colors*.) Two sites with all three transports therefore have five
possible tunnels.

- **Hub-and-spoke**: branches have tunnels only to the hub (headquarters or a data centre). Few
  tunnels, central inspection, but branch-to-branch traffic **hairpins** through the hub.
- **Full mesh**: every pair of sites has tunnels. Direct paths, but the number grows as *n*², and
  every edge must hold all those IPsec security associations.
- **On-demand (dynamic) mesh**: hub-and-spoke by default; when two branches start talking, the
  controller tells both edges to build a direct tunnel and removes it when traffic stops (the idea
  behind DMVPN).
- **Regional hubs** combine them: full mesh between a few hubs, spokes to the nearest one.

### Example 2: tunnels and latency

[`examples/overlay_topology.py`](examples/overlay_topology.py) counts tunnels for six South African
and Namibian sites and for larger networks:

```console
Tunnels between two sites with all three transports: 5

6 sites:
  hub-and-spoke    25 tunnels
  full mesh        75 tunnels
  on-demand        40 tunnels

Branch-to-branch latency (one way):
  Cape Town -> Durban      via the hub  26 ms   direct  20 ms
  Cape Town -> Gqeberha    via the hub  32 ms   direct  10 ms
  Windhoek -> Cape Town    via the hub  40 ms   direct  16 ms

Scaling (3 transports per site; on-demand assumes 5% of branch pairs talk at once):
   sites  hub-and-spoke   full mesh  on-demand
      10             45         225         50
     100            495      24,750      1,705
    1000          4,995   2,497,500    129,620
```

## 5. Internet breakout, the cloud and SASE

- **Direct internet access** (local breakout): SaaS and web traffic leaves at the branch instead of
  hairpinning through headquarters. That removes latency but also removes the central firewall from
  the path, so the edge needs its own firewall (lecture 6), or the traffic goes to a cloud security
  service.
- **Cloud on-ramps**: virtual edges run inside AWS, Azure or Google Cloud, or the provider's own WAN
  service (AWS Cloud WAN, Azure Virtual WAN) joins the overlay, so branches reach cloud workloads
  through the same policy.
- **SASE** (secure access service edge, a term from Gartner, 2019) combines SD-WAN with cloud-delivered
  security: secure web gateway, cloud access security broker, firewall as a service and **zero-trust
  network access** (NIST SP 800-207, lecture 6). Branches and remote users connect to the nearest
  point of presence, and the same policy applies wherever the user is.

## 6. What to watch in practice

- **MTU**: IPsec adds 50-80 bytes per packet. Clamp the TCP MSS on the tunnels or expect the black
  holes of lecture 6.
- **Asymmetric paths**: flows can leave on one transport and return on another; stateful firewalls in
  the path must see both directions.
- **Underlay diversity**: two "different" providers on the same fibre duct fail together. Ask where
  the cables run.
- **Visibility**: the orchestrator's per-application statistics are only as good as its application
  identification; verify with captures (lecture 1) when users complain.
- **Security of the orchestrator**: it can reconfigure every branch at once. Protect it with strong
  authentication, role-based access and change control.

## Key takeaways

- SD-WAN builds an encrypted overlay over several transports and steers each application by measured
  path quality, not by link state alone.
- Probes measure latency, jitter and loss; SLA classes and preferences decide the path; rolling windows
  and hold-down timers trade reaction speed against flapping.
- A brownout is invisible to up/down routing; this is SD-WAN's main advantage over MPLS with static
  failover.
- Hub-and-spoke is simple but hairpins; full mesh grows as *n*²; on-demand tunnels give direct paths
  only where needed.
- Local internet breakout needs security at the edge or in the cloud (SASE).

## Exercises

1. In `path_selection.py`, set `WINDOW = 1`. How do the violation seconds change? Add a single bad
   probe on MPLS at t = 10 and count the path changes. Then try `WINDOW = 15`.
2. Add a hold-down rule: return to a preferred path only after it has met the SLA for 10 consecutive
   seconds. What changes in the path-change log?
3. Add a fourth class, "video", with latency ≤ 200 ms, jitter ≤ 40 ms, loss ≤ 2%. Where does it go
   during the brownout?
4. In `overlay_topology.py`, remove LTE from every site. How many tunnels per site pair now? What
   happens to the scaling table?
5. A branch says Teams calls are poor every afternoon but "the link is up". Which three measurements
   would you ask the SD-WAN orchestrator for, and what would each tell you?

## References

- Yang, Z., Cui, Y., Li, B., Liu, Y. & Xu, Y. 2019. *Software-Defined Wide Area Network (SD-WAN):
  Architecture, Advances and Opportunities*. 28th International Conference on Computer Communication
  and Networks (ICCCN). <https://doi.org/10.1109/ICCCN.2019.8847124>
- MEF. 2019. *MEF 70: SD-WAN Service Attributes and Services*. <https://www.mef.net/>
- Kent, S. & Seo, K. 2005. *Security Architecture for the Internet Protocol*. RFC 4301.
  <https://www.rfc-editor.org/rfc/rfc4301>
- Katz, D. & Ward, D. 2010. *Bidirectional Forwarding Detection (BFD)*. RFC 5880.
  <https://www.rfc-editor.org/rfc/rfc5880>
- Rose, S. et al. 2020. *Zero Trust Architecture*. NIST SP 800-207.
  <https://csrc.nist.gov/pubs/sp/800/207/final>
- Cisco. *Cisco Catalyst SD-WAN design guide*.
  <https://www.cisco.com/c/en/us/td/docs/solutions/CVD/SDWAN/cisco-sdwan-design-guide.html>

[Course index](../README.md) · Previous: [Lecture 10 · Software-defined networking](../10-software-defined-networking/README.md)
