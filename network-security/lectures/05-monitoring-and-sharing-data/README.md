# Lecture 5 · Monitoring, response and sharing network data

## Learning goals

By the end of this lecture you can:

1. choose which **logs** a network needs, and collect them so they can be trusted and correlated;
2. explain what a **SIEM** and a **SOC** do, and turn hundreds of alerts into a few incidents;
3. outline **incident response** as NIST SP 800-61 describes it;
4. share **threat intelligence** (indicators, tactics) with STIX, TAXII and MISP, and explain why some
   indicators are worth more than others;
5. explain why **anonymised traffic traces** leak, using enumeration, fingerprinting and injection
   attacks;
6. explain what **differential privacy** guarantees for shared network data, and what its unit of
   privacy means in practice.

## 1. Visibility: logs worth having

Detection (lecture 4) needs evidence, and evidence comes from logs. A network's essential sources:

| Source | Tells you | Answers questions like |
|---|---|---|
| Firewall | allowed and denied connections | who tried to reach the database from outside? |
| Flow records (NetFlow, IPFIX, Zeek `conn.log`) | every conversation: who, when, how much | which internal host sent 4 GB to an unknown address at 02:00? |
| DNS resolver | every name looked up | which hosts resolved a known malicious domain? |
| Web proxy | URLs, user agents | who downloaded the dropper? |
| Authentication (Active Directory, VPN, cloud identity) | logons, failures, privileges used | which account logged on from two countries in one hour? |
| IDS/IPS | alerts | which signatures fired, against what? |
| Endpoints (EDR, system logs) | processes, file changes | what ran after the user opened the attachment? |

Three conditions make logs usable as evidence (NIST SP 800-92):

- **Synchronised clocks.** Correlating a firewall entry with a logon is impossible if the two clocks
  disagree; every device uses NTP.
- **Central collection.** Logs are shipped (syslog, RFC 5424, or agents) to a central store as they
  are written. An attacker who controls a host can edit its local logs, but not copies already sent
  elsewhere.
- **Integrity and retention.** Store logs append-only, protect them with MACs or signatures
  (lecture 1), and keep them long enough: intrusions are often discovered months after they start.

## 2. SIEM and SOC: from alerts to incidents

A **security information and event management** (SIEM) system collects events from all sources,
normalises them into one format, enriches them (asset owner, criticality, geolocation, threat
intelligence) and **correlates** them. A **security operations centre** (SOC) is the team, the
processes and the tools that watch the SIEM and respond. Its enemy is **alert fatigue**: when most
alerts are noise (the base-rate fallacy of lecture 4), analysts stop reading them, and the real
attack hides in the queue. **SOAR** (security orchestration, automation and response) tools automate
the routine steps: look up an address, isolate a host, open a ticket.

### Example 1: correlating a morning's alerts

[`examples/alert_correlation.py`](examples/alert_correlation.py) groups events by source and time,
then ranks the groups by the criticality of what they touched and the evidence they carry:

```console
506 events from 3 sensors -> 45 candidate incidents

Top of the queue:
   priority 10  10.0.1.20      -> domain controller  150 events over    7 min: credential access
   priority  9  203.0.113.45   -> web server         312 events over    9 min: reconnaissance -> exploitation
   priority  5  10.0.1.33      -> domain controller    1 events over    0 min: credential access

43 low-priority incidents (single scans, single mistyped passwords) can wait or be closed in bulk.
```

The analyst now reads two incidents first instead of 506 events. The ranking encodes judgement: an
internal laptop hammering the domain controller suggests a compromised host *inside*, worse than an
internet scanner that has not got in. Correlation rules are only as good as that judgement, and they
need the same tuning as IDS signatures.

## 3. Incident response

NIST SP 800-61 has long described incident response as a lifecycle: **preparation**; **detection
and analysis**; **containment, eradication and recovery**; and **post-incident activity** (lessons
learned). Revision 3 (2025) recasts it around the six functions of the Cybersecurity Framework 2.0
(lecture 1), making clear that preparation (Govern, Identify, Protect) and improvement are continuous
rather than steps before and after an incident.

For network evidence, two practical rules:

- **Contain without destroying evidence.** Isolating a host (a switch port into a quarantine VLAN)
  preserves its memory and disk; switching it off loses the memory. Capture traffic of the affected
  segment before changing anything.
- **Keep a chain of custody.** Record who collected each capture or log, when, and how it was
  protected (hashes, lecture 1), so that it holds up in a disciplinary or legal process.

## 4. Sharing what you learn: threat intelligence

Organisations share what they learn about attacks so that others can detect them sooner:

- **Indicators of compromise** (IoCs): IP addresses, domains, file hashes, URLs.
- **Tactics, techniques and procedures** (TTPs): *how* the attacker works, in MITRE ATT&CK terms
  (lecture 2).

Bianco's **Pyramid of Pain** (2013) ranks indicators by how much it hurts the attacker when defenders
use them: file hashes and IP addresses are trivial to change; domains a little harder; network and
host artefacts, tools, and finally TTPs are the hardest, because changing them means changing how the
attacker operates. The format standard is **STIX 2.1** (OASIS) for describing threats, and
**TAXII 2.1** for exchanging them; **MISP** is the widely used open-source sharing platform.

Indicators are easy to share because they describe the *attacker*. Traffic is hard to share, because
it describes *you*.

## 5. Sharing network traffic

Researchers, vendors and other defenders all want real traffic: to build and test detectors
(lecture 4), to measure the internet, to reproduce results. Raw traces cannot be shared: they reveal
who communicated with whom, internal addresses, services and software versions, and under laws such
as POPIA (South Africa) and the GDPR, addresses and traffic patterns may be personal information.

The traditional answer is **anonymisation**:

| Method | What it does | What survives | Weakness |
|---|---|---|---|
| Removal / truncation | drop addresses, or keep only the /24 | coarse location | destroys the per-host analysis most research needs |
| Hashing | replace each address by its hash | linkability: one host = one token | **reversible by enumeration**: IPv4 has only 2^32 addresses |
| Keyed hashing (HMAC) | hash with a secret key | linkability | no structure; still vulnerable to fingerprinting |
| **Prefix-preserving** (Crypto-PAn) | keyed bit-by-bit mapping that keeps shared prefixes | subnet structure, routing analyses | fingerprinting and injection reveal mappings, and the structure spreads each revelation to neighbours |

### Example 2: three ways an anonymised trace leaks

[`examples/trace_anonymisation.py`](examples/trace_anonymisation.py)

```console
1. Hashed addresses, reversed by enumeration
   204 hashed addresses published; 204 recovered by hashing all 65,536 candidates

2. Prefix-preserving anonymisation keeps the subnet structure
   10.20.3.53  vs 10.20.3.99   share 25 bits -> 90.237.208.149  vs 90.237.208.203  share 25 bits
   10.20.3.53  vs 10.20.200.1  share 16 bits -> 90.237.208.149  vs 90.237.32.237   share 16 bits
   10.20.3.53  vs 192.0.2.1    share  0 bits -> 90.237.208.149  vs 215.183.44.182  share  0 bits

3. Injection attack on the published trace
   the only host receiving ports 7001-7005 is 90.237.208.149: that is 10.20.3.53
   30 anonymised hosts share its first 24 bits: all of them are in 10.20.3.0/24
   204 share its first 16 bits: the whole company network is now identified as 10.20.0.0/16
```

1. **Enumeration.** Hashing protects a value only when guessing it is infeasible. Every address of a
   /16 takes a fraction of a second to hash; all of IPv4 is within reach of one GPU.
2. **Prefix preservation** is the feature that makes Crypto-PAn traces useful, and the weakness that
   spreads every leak to the neighbours.
3. **Injection.** An outsider sends a distinctive pattern of packets before the capture (Brekne,
   Årnes & Øslebø, 2005). Finding it in the published trace reveals one mapping, and prefix
   preservation turns one mapping into the subnet of 30 hosts and the identity of the whole network.

Attackers also need no injection: **behavioural fingerprinting** matches anonymised hosts to real
ones by what they do (the host that answers on port 53 is the DNS server; the one receiving most port
443 connections is the web server), and Coull et al. (2007) showed that topology and the identities
of hosts can be inferred from anonymised traces this way. Pang et al. (2006), describing the
anonymisation tool they built, show how much of a trace (payloads, headers, timing) must be
considered beyond the addresses themselves. Mohammady et al.
(2018) frame it as a trade-off: every structure kept for utility is structure an attacker can use.

The root cause is that anonymisation releases **every real record**, transformed but one to one. As
long as a record exists in the output, the attacker can try to recognise it.

## 6. Differential privacy

**Differential privacy** (Dwork et al., 2006; Dwork & Roth, 2014) changes the question. Instead of
transforming records, a DP release is the output of a **randomised** computation over the whole
dataset, and the guarantee is about that computation: whether or not any one record is in the input,
every output is almost equally likely. "Almost" is the privacy budget ε: the probability of any
output changes by a factor of at most e^ε (with a small failure probability δ in the approximate
version).

Against the attacks of example 2:

- **Enumeration and fingerprinting** need records to recognise. A DP synthetic dataset or a set of
  noisy statistics contains no real record to match.
- **Injection** relies on the attacker's probe flows leaving a recognisable trace in the output. DP
  bounds how much *any* records can change the output: a group of k records changes the probability
  of any output by at most e^(kε) (group privacy). Five probe flows at ε = 0.1 per flow change it by
  at most a factor of e^0.5 ≈ 1.65, too little to identify one host among many.

What DP does **not** remove is the need to decide *what* is protected, the **unit of privacy**. If the
unit is one flow, a host that contributes 1,000 flows is protected only at 1,000ε by the same group
argument, which is no protection at all. A release that must protect hosts or users needs a
host-level or user-level unit, which costs far more accuracy. Every DP release of network data should
state its unit plainly.

DP data can be released in three forms: **noisy statistics** (counts of flows per port per hour),
**models trained with DP** (DP-SGD), and **DP synthetic data**, records generated so that the
generator as a whole satisfies DP. Synthetic data is the form researchers can use like an ordinary
dataset, which is why my study generates DP synthetic flows for training IDS classifiers
(lecture 4, section 10). The theory, with runnable examples, is in
[`differential-privacy-study`](https://github.com/Gael-Majestic/differential-privacy-study).

## 7. Looking back over the course

The five lectures form one argument:

1. Security is defined by what must not happen, against an attacker who controls the network
   (lecture 1).
2. Real attacks scan, spoof and flood; each leaves a recognisable shape in the traffic (lecture 2).
3. Defences reduce exposure but cannot tell hostile traffic from legitimate traffic on their own
   (lecture 3).
4. Intrusion detection makes that distinction, increasingly with machine learning on flow features,
   and lives or dies by its data and its evaluation (lecture 4).
5. The data it needs cannot be shared by anonymisation; differential privacy offers a guarantee that
   survives the attacks that break anonymisation (lecture 5).

## Key takeaways

- Log the right sources, with synchronised clocks, centrally, with integrity protection.
- Correlate alerts into incidents and rank them by asset and evidence; tune the rules like signatures.
- Contain without destroying evidence; keep a chain of custody.
- Share TTPs where you can: they hurt attackers more than IP addresses and hashes.
- Hashing small spaces is reversible; prefix preservation spreads every leak; injection and
  fingerprinting defeat one-to-one anonymisation.
- DP protects the presence of any one record by randomising the whole release; always ask what one
  "record" is.

## Exercises

1. Your firewall logs in local time and your domain controllers in UTC. Write the correlation query
   from example 1 that would fail because of this, and explain how you would notice.
2. In `alert_correlation.py`, the scanner waits 15 minutes between its port scan and its first
   exploitation attempt. What happens to the incidents, and how would you change the grouping?
3. Replace SHA-256 in step 1 of `trace_anonymisation.py` with HMAC-SHA256 and a secret key. Which of
   the three attacks still work?
4. Step 3 found the probes because ports 7001 to 7005 are unusual. Design an injection pattern that
   uses only ports 80 and 443. What does the attacker need to control?
5. A DP release of flow counts uses ε = 0.5 per flow. A host sent 40 flows that day. What does the
   guarantee say about that host? What would you change to protect hosts?

## References

- NIST SP 800-92, *Guide to Computer Security Log Management* (2006):
  <https://csrc.nist.gov/pubs/sp/800/92/final>
- NIST SP 800-61 Rev. 3, *Incident Response Recommendations and Considerations for Cybersecurity Risk
  Management: A CSF 2.0 Community Profile* (2025): <https://csrc.nist.gov/pubs/sp/800/61/r3/final>
- RFC 5424, *The Syslog Protocol*: <https://www.rfc-editor.org/rfc/rfc5424>
- OASIS Cyber Threat Intelligence, *STIX and TAXII*: <https://oasis-open.github.io/cti-documentation/>
- MISP threat sharing: <https://www.misp-project.org/>
- Bianco, D. 2013. *The Pyramid of Pain*.
  <https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html>
- Xu, J., Fan, J., Ammar, M. & Moon, S. B. 2002. Prefix-preserving IP address anonymization:
  measurement-based security evaluation and a new cryptography-based scheme. *IEEE ICNP*.
  <https://doi.org/10.1109/ICNP.2002.1181415>
- Brekne, T., Årnes, A. & Øslebø, A. 2005. Anonymization of IP traffic monitoring data: attacks on two
  prefix-preserving anonymization schemes and some proposed remedies. *Privacy Enhancing Technologies
  (PET 2005)*, LNCS 3856. <https://doi.org/10.1007/11767831_12>
- Pang, R., Allman, M., Paxson, V. & Lee, J. 2006. The devil and packet trace anonymization. *ACM
  SIGCOMM Computer Communication Review*, 36(1): 29–38. <https://doi.org/10.1145/1111322.1111330>
- Coull, S. E., Wright, C. V., Monrose, F., Collins, M. P. & Reiter, M. K. 2007. Playing devil's
  advocate: inferring sensitive information from anonymized network traces. *NDSS*.
- Mohammady, M. et al. 2018. Preserving both privacy and utility in network trace anonymization. *ACM
  CCS*. <https://doi.org/10.1145/3243734.3243809>
- Dwork, C., McSherry, F., Nissim, K. & Smith, A. 2006. Calibrating noise to sensitivity in private
  data analysis. *Theory of Cryptography Conference*. <https://doi.org/10.1007/11681878_14>
- Dwork, C. & Roth, A. 2014. *The Algorithmic Foundations of Differential Privacy*.
  <https://www.cis.upenn.edu/~aaroth/Papers/privacybook.pdf>
- Protection of Personal Information Act 4 of 2013 (POPIA), South Africa.
  <https://www.gov.za/documents/protection-personal-information-act>
