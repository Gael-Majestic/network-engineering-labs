# Lecture 10 · Software-defined networking

## Learning goals

By the end of this lecture you can:

1. separate a network device into its **management**, **control** and **data planes**, and explain what
   changes when the control plane moves to a central **controller**;
2. describe how a controller programs switches with **flow tables** (OpenFlow) and the difference
   between **reactive** and **proactive** flow installation;
3. explain **overlays**: how **VXLAN** builds many isolated virtual networks on one IP underlay, and
   what its overhead does to the MTU;
4. recognise SDN in practice: data centre fabrics, cloud virtual networks, Kubernetes networking and
   network automation;
5. weigh the benefits of SDN against its risks.

## 1. Three planes

Every router and switch does three jobs:

| Plane | Job | Speed | Example |
|---|---|---|---|
| **Management** | configuration and monitoring by people and tools | minutes | SSH, SNMP, NETCONF |
| **Control** | deciding where traffic should go | seconds | OSPF, BGP, spanning tree (lecture 3) |
| **Data** (forwarding) | moving each packet according to those decisions | nanoseconds | the forwarding table in hardware |

In a traditional network every device runs its own control plane: each OSPF router builds its own map
and computes its own routes (lecture 3). The network's behaviour *emerges* from hundreds of devices
configured one by one, often by hand, through a CLI that differs per vendor.

**Software-defined networking** (SDN) moves the control plane into a logically central
**controller** that sees the whole network. The devices keep only the data plane and an interface the
controller programs:

```mermaid
flowchart TB
    A[Applications: routing, firewall policy, load balancing] -->|northbound API: REST, gRPC| C[SDN controller<br>global view of the topology]
    C -->|southbound API: OpenFlow, P4Runtime, NETCONF| S1[Switch S1<br>flow table]
    C --> S2[Switch S2<br>flow table]
    C --> S3[Switch S3<br>flow table]
    S1 --- S2 --- S3
```

The controller is "logically" central: in production it runs as a cluster of three or more servers
(ONOS and OpenDaylight both replicate state with consensus protocols) so it is not a single point of
failure.

## 2. Flow tables and OpenFlow

**OpenFlow** (McKeown et al., 2008) was the first open southbound protocol. An OpenFlow switch holds
**flow tables**; each entry has:

- a **match** on header fields (ingress port, MAC addresses, VLAN, IP addresses, protocol, ports;
  anything not listed is a wildcard);
- a **priority** (the highest-priority matching entry wins);
- **actions**: output to a port, drop, rewrite a header, push a VLAN tag, send to the controller;
- **counters** (packets and bytes), which give the controller precise traffic statistics.

The controller and switches exchange a few message types: **packet-in** (switch -> controller: "no
entry matched this packet"), **flow-mod** (controller -> switch: add, change or delete an entry),
**packet-out** (send this packet) and **port-status** (a link went up or down).

- **Reactive** installation: wait for the first packet of a flow, handle the packet-in, install
  entries. It is flexible, but the first packet is slow and a flood of new flows can overload the
  controller.
- **Proactive** installation: install entries before traffic arrives. Production networks are almost
  entirely proactive, and policy must be: see the guest in example 1.

### Example 1: a controller on the lecture 3 campus

[`examples/sdn_controller.py`](examples/sdn_controller.py) replaces the five routers of
[`examples/campus.json`](../../examples/campus.json) with flow-table switches. Only the controller
runs Dijkstra (the same netlabs code as lecture 3):

```console
0. Proactive policy: 1 drop entry installed on S2 before any traffic

1. Reactive flow setup: h1 (on S1) -> server (on S4)
  first packet               S1 -> S2 -> S3 -> S4       deliver  (asked the controller)
  second packet              S1 -> S2 -> S3 -> S4       deliver  (no controller involved)
   the controller sent 4 flow-mods; the slow S1-S4 link (cost 10) is avoided

2. The guest (on S2) tries the server; S2 already has h1's entry for that destination
  guest, first packet        S2                         drop     (no controller involved)
  guest, second packet       S2                         drop     (no controller involved)

3. The S3-S4 link fails; the controller reprograms the path
  h1 -> server               S1 -> S2 -> S3 -> S5 -> S4 deliver  (no controller involved)
   5 flow-mods; the switches computed nothing

Flow tables (like `ovs-ofctl dump-flows`):
  S2  priority=200 src=10.0.9.20,dst=10.0.4.10        actions=drop       n_packets=2
  S2  priority=100 dst=10.0.4.10                      actions=output:S3  n_packets=1
```

Look at S2: h1's forwarding entry matches *any* packet to the server. Had the policy been installed
reactively (on the guest's first packet-in), there would have been no packet-in: the guest's packets
would have matched h1's entry and reached the server. The proactive priority-200 drop is what makes
the policy hold. This is the kind of reasoning SDN demands: the network does exactly what the tables
say, no more.

**P4** goes one step further: it programs *what the switch can parse and match on*, not only the
table contents, so new protocols need no new hardware.

## 3. Overlays and VXLAN

Most SDN deployed today does not replace routing in the physical network. Instead, the physical
network (the **underlay**) stays a simple, fast, routed IP fabric (often leaf-spine with BGP and ECMP),
and virtual networks (**overlays**) are built on top with tunnels between hypervisors or leaf
switches. The controller programs only the tunnel end points.

**VXLAN** (RFC 7348) is the most common overlay. A **VTEP** (VXLAN tunnel end point: a hypervisor's
virtual switch or a leaf switch) wraps each tenant Ethernet frame:

```text
| outer Ethernet 14 | outer IPv4 20 | UDP 8 (dst 4789) | VXLAN 8 (VNI) | tenant frame (14 + up to 1500) |
```

- The **VNI** (VXLAN network identifier) is 24 bits: about 16 million segments, against 4094 VLANs.
  Each tenant or virtual network gets its own VNI, so tenants can reuse the same IP addresses.
- The overlay adds **50 bytes**. A 1500-byte tenant packet becomes a 1550-byte underlay packet, so the
  underlay needs a larger MTU (data centres use 9000-byte jumbo frames) or the tenants must use 1450.
  Forgetting this produces the PMTUD black holes of lecture 6.
- The outer UDP source port is a **hash of the inner flow**, so the underlay's ECMP spreads different
  tenant flows across different paths while keeping each flow in order.
- VTEPs must learn which VTEP hosts which MAC address. Early VXLAN used multicast flooding; today
  **EVPN** (BGP carrying MAC and IP routes, RFC 7432 and RFC 8365) or the SDN controller distributes
  this table. Geneve (RFC 8926) is a newer, extensible alternative.

### Example 2: VXLAN encapsulation

[`examples/vxlan.py`](examples/vxlan.py) builds the header, wraps tenant frames for two tenants with
identical addresses, and checks the overhead:

```console
1. The VXLAN header for VNI 5001: 08 00 00 00 00 13 89 00

2. Overhead
   tenant IP packet 1500 bytes  ->  tenant frame 1514 bytes
   outer IP packet 1550 bytes = 20 IP + 8 UDP + 8 VXLAN + 1514 inner frame
   overhead 50 bytes: the underlay MTU must be at least 1550
   (or the tenants' MTU must drop to 1450); data centres use 9000

3. Two tenants, the same addresses, one wire
   tenant A: 10.0.0.5 -> 10.0.0.6 in VNI 5001  ->  VTEP 2 delivers to VM A-web
   tenant B: 10.0.0.5 -> 10.0.0.6 in VNI 5002  ->  VTEP 2 delivers to VM B-db
```

## 4. SDN in practice

- **Cloud virtual networks.** An AWS VPC or Azure VNet is an overlay programmed by the provider's
  controller: subnets, route tables and security groups are flow entries on the hypervisors, not
  configuration on physical routers.
- **Data centre fabrics.** Leaf-spine underlay plus VXLAN/EVPN overlay, managed by a controller
  (Cisco ACI, Arista CloudVision, VMware NSX, or open-source tools).
- **Kubernetes.** CNI plugins such as Calico, Cilium and Flannel build pod networks with routing,
  VXLAN or eBPF, and turn NetworkPolicy objects into filtering rules on every node.
- **Open vSwitch** (OVS) is the programmable virtual switch inside many hypervisors and OpenStack.
- **Network automation.** Even without a controller, configuring devices from code (Ansible,
  NETCONF/YANG, Terraform) and storing intent in Git applies the same idea: the desired state is
  defined in software and pushed to the devices.
- **SD-WAN** applies SDN to the wide-area network (lecture 11).

## 5. Benefits and risks

| Benefits | Risks |
|---|---|
| one place to define policy; consistent everywhere | the controller is a critical dependency: cluster it, protect it |
| fast change and automation through APIs | a bug in the controller or an application affects the whole network at once |
| global view: better traffic engineering, precise counters | the control channel must be secured (TLS) and reachable |
| commodity hardware; vendor-neutral protocols | new skills: debugging flow tables and overlays, not only CLI configs |
| overlays give isolation and mobility for virtual machines | overlays hide the underlay; MTU and troubleshooting across layers |

## Key takeaways

- Devices have management, control and data planes; SDN centralises the control plane.
- Switches match packets against flow tables (match, priority, actions, counters); the controller
  programs them with flow-mods and learns about traffic through packet-ins.
- Install policy proactively and at a higher priority; reactive setup suits only ordinary forwarding.
- Overlays such as VXLAN give each tenant its own network over a shared IP underlay; mind the 50-byte
  overhead.
- Cloud networks, data centre fabrics and Kubernetes are all SDN in practice.

## Exercises

1. In `sdn_controller.py`, add a second destination host on S5 and send traffic to it from S1. How many
   packet-ins and flow-mods does it take?
2. Remove the proactive policy and install the drop reactively in `packet_in` instead. Run the example
   and explain what happens to the guest's packets, and why.
3. Make the flow entries match on both `src` and `dst`. What does this change for the policy problem,
   and what does it cost in table size with 1000 hosts?
4. In `vxlan.py`, set the underlay MTU to 1500 and find the largest tenant TCP payload that still
   fits without fragmentation.
5. Install Open vSwitch or Mininet in a Linux VM, build three switches, and use `ovs-ofctl dump-flows`
   to watch the entries a controller installs.

## References

- McKeown, N. et al. 2008. *OpenFlow: enabling innovation in campus networks*. ACM SIGCOMM Computer
  Communication Review, 38(2), pp. 69-74. <https://doi.org/10.1145/1355734.1355746>
- Kreutz, D. et al. 2015. *Software-Defined Networking: A Comprehensive Survey*. Proceedings of the
  IEEE, 103(1), pp. 14-76. <https://doi.org/10.1109/JPROC.2014.2371999>
- Bosshart, P. et al. 2014. *P4: programming protocol-independent packet processors*. ACM SIGCOMM
  Computer Communication Review, 44(3), pp. 87-95. <https://doi.org/10.1145/2656877.2656890>
- Mahalingam, M. et al. 2014. *Virtual eXtensible Local Area Network (VXLAN)*. RFC 7348.
  <https://www.rfc-editor.org/rfc/rfc7348>
- Sajassi, A. et al. 2018. *A Network Virtualization Overlay Solution Using Ethernet VPN (EVPN)*.
  RFC 8365. <https://www.rfc-editor.org/rfc/rfc8365>
- Open Networking Foundation. *OpenFlow Switch Specification 1.5.1*.
  <https://opennetworking.org/wp-content/uploads/2014/10/openflow-switch-v1.5.1.pdf>
- Open vSwitch documentation: <https://docs.openvswitch.org/>

[Course index](../README.md) · Previous: [Lecture 9 · Group Policy](../09-group-policy/README.md) ·
Next: [Lecture 11 · SD-WAN](../11-sd-wan/README.md)
