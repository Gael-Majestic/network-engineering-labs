# Network security: attacks, defences and intrusion detection

A five-lecture course on network security, written while preparing a master's study on
**differentially private synthetic network traffic for machine-learning intrusion detection**. It
runs from the basic ideas (what we protect, against whom, with which tools) through the attacks and
defences of real networks to its longest lecture, on **intrusion detection systems**: how they turn
packets into alerts, how they are evaluated, why their datasets are hard to get and easy to get
wrong, and where my research fits in.

Each lecture explains the concepts and then demonstrates them with **runnable examples**. Every
example asserts what its lecture claims, and CI runs all of them, so the outputs shown in the text
are real.

| # | Lecture | You will learn | Examples |
|---|---|---|---|
| 1 | [Security foundations](lectures/01-security-foundations/README.md) | CIA, threats and risk, Dolev-Yao and STRIDE, defence in depth, hash vs MAC vs signature, key exchange and TLS | hash, HMAC and replay; Diffie-Hellman and a man in the middle |
| 2 | [Network attacks](lectures/02-network-attacks/README.md) | kill chain and ATT&CK, port scans, ARP/IP/DNS spoofing, DoS families, SYN flood, UDP flood, reflection and amplification, attacks as flows | a SYN flood against a backlog, and SYN cookies; DNS amplification, the victim's flows and BCP 38 |
| 3 | [Network defences](lectures/03-network-defences/README.md) | default deny and chokepoints, firewall types and the DMZ, segmentation and zero trust, TLS/IPsec/WireGuard, switch/routing/DNS hardening, DDoS mitigation | token-bucket rate limiting against direct and spoofed floods; lateral movement in a flat and a segmented network |
| 4 | [Intrusion detection systems](lectures/04-intrusion-detection/README.md) | IDS vs IPS and sensor placement, signature/anomaly/protocol analysis, Suricata rules, NetFlow/IPFIX/CICFlowMeter, CUSUM, ML-based IDS and its datasets, pitfalls, base-rate fallacy, evasion, the data problem, **how my research fits** | a signature engine with an evasion and a false positive; one connection under three flow meters; CUSUM against a low-rate SYN flood; a flow classifier on two capture days; the base-rate fallacy; insertion with a short TTL |
| 5 | [Monitoring, response and sharing data](lectures/05-monitoring-and-sharing-data/README.md) | log sources and log integrity, SIEM and SOC, incident response (SP 800-61r3), threat intelligence and the Pyramid of Pain, anonymisation and its attacks, differential privacy and the unit of privacy | correlating 506 alerts into incidents; hashing, prefix preservation and an injection attack on an anonymised trace |
<!-- syllabus -->

The course is the security part of this repository and builds on its networking course in
[`lectures/`](../lectures/README.md) (layers, IP, TCP and UDP, DNS, firewalls). It leads into two
companions in [`differential-privacy-study`](https://github.com/Gael-Majestic/differential-privacy-study):
the course [`ml-for-ids/`](https://github.com/Gael-Majestic/differential-privacy-study/tree/main/ml-for-ids), on the classifiers an IDS learns, and the DP study notes, on the
privacy guarantee that lets organisations share the data those classifiers need.

## How to follow the course

```bash
git clone https://github.com/Gael-Majestic/network-engineering-labs.git
cd network-engineering-labs/network-security
python -m pip install -e ".[dev]"

# run any example
python lectures/01-security-foundations/examples/integrity_and_hmac.py

# run them all (each one checks its own claims)
python -m pytest -v
```

For each lecture: read the text, run the examples, then try the exercises, predicting the result
before you run the code.

Prerequisites: basic Python, and networking at the level of TCP/IP layers, ports and the TCP
handshake.

## Layout

```text
lectures/NN-topic/README.md     the lecture text
lectures/NN-topic/examples/     runnable examples that assert their claims
src/netsec/packets.py           a minimal packet model and traffic generators (benign, SYN flood,
                                UDP flood, DNS reflection)
src/netsec/flows.py             a flow meter: packets to bidirectional flows with CICFlowMeter-style
                                features, with three closing rules and de-duplication
tests/                          unit tests for the flow meter, and a runner for every example
```

## A note on safety

The attack code here generates *descriptions* of packets in memory, to study their shape and to
test detectors. It sends nothing. Never run attack tools against networks you do not own or do not
have written permission to test; in South Africa that is an offence under the Cybercrimes Act 19 of
2020.

## How this was built

Written with the help of Claude Code (Anthropic's AI coding assistant). I reviewed the text and the
code, ran the tests and the examples, and can explain each design choice.

## Licence

[MIT](LICENSE) © 2026 Kalala Gaël Kapia
