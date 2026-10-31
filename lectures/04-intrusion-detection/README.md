# Lecture 4 · Intrusion detection systems

This is the longest lecture of the course, because intrusion detection is where everything before it
meets: the attacks of lecture 2 are what an IDS looks for, and the defences of lecture 3 are what it
backs up. It is also the field of my master's study, which section 10 connects to each idea here.

## Learning goals

By the end of this lecture you can:

1. define an **IDS** and an **IPS**, name the four types in NIST SP 800-94, and decide where to place
   a network sensor;
2. explain the three **detection methods** (signature, anomaly, stateful protocol analysis) and their
   trade-offs;
3. read and write a **Snort/Suricata rule**, and show how normalisation defeats a simple evasion;
4. explain how packets become **flow records** (NetFlow, IPFIX, CICFlowMeter), and why the flow
   meter's rules shape every dataset built on it;
5. build a statistical **anomaly detector** (CUSUM) and explain why anomaly detection is hard in
   practice;
6. describe the **machine-learning IDS** pipeline, the public datasets it is trained on, their known
   flaws, and the common pitfalls of evaluating it;
7. evaluate an IDS correctly, accounting for the **base-rate fallacy**;
8. explain **evasion** (insertion, encryption, adversarial inputs) and concept drift;
9. explain why IDS research needs **shared traffic data**, why organisations cannot share it, and how
   differentially private synthetic traffic addresses that.

## 1. What an IDS is

James Anderson (1980) proposed that audit records could reveal misuse of a computer; Dorothy Denning
(1987) turned this into a general model: a system that watches activity, compares it with profiles
of normal behaviour and with rules, and reports deviations. That is still the definition.

An **intrusion detection system (IDS)** monitors events (packets, flows, logs, system calls) and
raises **alerts** about likely attacks. It is passive: it reports, a human or another system
responds. An **intrusion prevention system (IPS)** sits *inline*, so traffic passes through it, and
can drop or reset what it detects. The price of prevention is risk: an IPS false positive blocks a
legitimate user, and an overloaded IPS slows the whole network.

Four outcomes, the vocabulary of every IDS evaluation:

| | Alert raised | No alert |
|---|---|---|
| **Attack happened** | true positive (TP) | false negative (FN): a miss |
| **No attack** | false positive (FP): a false alarm | true negative (TN) |

### Types and placement

NIST SP 800-94 distinguishes four types of IDPS (intrusion detection and prevention system):

| Type | Watches | Sees | Misses |
|---|---|---|---|
| **Network-based** (NIDS) | packets on a network segment | scans, floods, exploits in clear-text protocols | encrypted payloads; traffic on other segments |
| **Wireless** | radio traffic of WLANs | rogue access points, deauthentication floods | everything on the wire |
| **Network behaviour analysis** (NBA) | flow records (NetFlow, IPFIX) | DoS, scans, unusual traffic volumes, new services | payload content |
| **Host-based** (HIDS) | one host: logs, processes, file integrity | what happened *on* the host, including after decryption | anything on the network that never touches the host |

A NIDS sensor needs a copy of the traffic, from one of two sources:

- a **SPAN (mirror) port**: the switch copies traffic of chosen ports or VLANs to the sensor's port.
  Cheap and flexible, but the switch drops copies when it is busy, and depending on the
  configuration it can copy a packet more than once (once entering, once leaving), a source of
  **duplicated packets** in captures;
- a **network TAP**: a passive device on the cable that copies every frame exactly once. Reliable,
  but it must be installed in the link.

Placement follows the chokepoint principle of lecture 3: behind the internet firewall (to see what
got through), in the DMZ, and, after segmentation, between internal zones, where lateral movement
becomes visible.

## 2. Three ways to detect

NIST SP 800-94 names three detection methodologies. Real products combine them.

| Method | How | Strengths | Weaknesses |
|---|---|---|---|
| **Signature-based** (misuse) | match known attack patterns: byte strings, header values, thresholds | precise, explainable alerts; few false positives for good rules | blind to new attacks and to variants; rules need constant updating |
| **Anomaly-based** | learn what is normal, alert on deviations | can find unknown attacks | many false positives; "normal" changes; attackers can blend in |
| **Stateful protocol analysis** | compare behaviour with how a protocol *should* work (its state machine) | finds protocol abuse, e.g. commands out of order | expensive; needs a model of every protocol and its quirks |

Machine-learning detectors trained on labelled attacks (section 6) sit between the first two: like
signatures, they learn known attacks; like anomaly detectors, they generalise from statistics rather
than exact patterns.

## 3. Signature-based detection

**Snort** (Roesch, 1999) made signature-based network IDS mainstream; **Suricata** (Open Information
Security Foundation) uses a compatible rule language with multi-threading and protocol parsers;
**Zeek** (formerly Bro; Paxson, 1999) takes a different approach, turning traffic into rich logs of
connections, DNS queries, HTTP requests and TLS handshakes, with a scripting language for detection.

A Suricata rule:

```text
alert tcp any any -> $HOME_NET 80 (msg:"Path traversal"; flow:to_server,established; http.uri; content:"/etc/passwd"; sid:1000002; rev:1;)
```

- `alert`: the **action** (an IPS also has `drop` and `reject`);
- `tcp any any -> $HOME_NET 80`: the **header**: protocol, source address and port, direction,
  destination address and port;
- `(...)`: the **options**: the alert text, conditions on the connection state (`flow`), what to
  match (`content`), and the rule's identifier and revision (`sid`, `rev`).

The header selects packets cheaply; the options do the expensive matching. `http.uri` is a **sticky
buffer**: the following `content` is matched against the request URI *after* Suricata has parsed and
normalised it, not against raw bytes.

### Example 1: a signature engine, an evasion, and a false positive

[`examples/signature_engine.py`](examples/signature_engine.py) implements a subset of this language and
runs three rules over five minutes of web traffic containing a path-traversal attack (plain and
URL-encoded), a harmless blog URL, and a SYN flood:

```console
6,327 packets inspected against 3 rules

sid 1000001  Path traversal: /etc/passwd in payload
         2 alerts, sources ['10.0.1.77', '10.0.9.9']
sid 1000002  Path traversal: /etc/passwd in normalised URI
         3 alerts, sources ['10.0.1.77', '10.0.9.10', '10.0.9.9']
sid 1000003  Possible SYN flood
         15 alerts, sources spoofed, many

encoded attack   '/static/..%2f..%2f..%2fetc%2fpasswd'
normalised URI   '/etc/passwd'
```

Three lessons in one output:

- **Evasion by encoding.** The raw-bytes rule (1000001) misses `10.0.9.10`, whose request spells the
  same path as `..%2f..%2f`. The web server decodes it; the rule did not. Rule 1000002 matches the
  normalised URI and catches it. Every protocol has such equivalent spellings (URL encoding, Unicode,
  case, whitespace, fragmentation), so a NIDS must decode traffic the way the target does.
- **False positives.** Both rules alert on `10.0.1.77`, a blog post whose URL merely *mentions*
  `/etc/passwd`. Signatures match strings, not intent. Rule writers trade precision against
  coverage, and analysts tune rules to their own network.
- **Thresholds turn counts into signatures.** Rule 1000003 fires once per 200 SYNs to the same host
  within a second. The 300 ordinary connections in the traffic never come close; the flood triggers
  it 15 times.

## 4. From packets to flows

Inspecting every byte does not scale to a busy backbone, and with TLS everywhere there is often no
readable payload anyway. **Flow monitoring** summarises traffic instead: one record per
conversation, with counts, sizes, timings and flags.

- **NetFlow** (Cisco; version 9 is RFC 3954) and its standard successor **IPFIX** (RFC 7011) export
  flow records from routers and switches to a *collector*. A flow is keyed by the **5-tuple**
  (protocol, source and destination address and port), usually one direction per record; RFC 5103
  defines **bidirectional flows** (biflows), one record for both directions.
- On busy links, exporters often **sample** (keep 1 packet in N), which loses small flows entirely.
- Research datasets compute much richer records offline from packet captures. **CICFlowMeter**,
  from the Canadian Institute for Cybersecurity, computes more than 80 features per bidirectional
  flow, and its CSV columns (`Flow Duration`, `Total Fwd Packets`, `Init_Win_bytes_forward`, …) have
  become the de facto feature set of IDS research, including the CIC-IDS2017 and CIC-DDoS2019
  datasets.

A flow meter must make decisions that the packets do not make for it:

- **Direction.** Which side is "forward"? Usually the sender of the first packet seen.
- **When a flow ends.** At a timeout (CICFlowMeter: 120 s after the first packet), at a TCP FIN or
  RST, or when the connection is fully closed? A connection closes with a FIN from each side and a
  final ACK, so the rule changes how many records one connection produces.
- **Which packets count.** Retransmissions, duplicated captures, IP fragments.

### Example 2: the same packets, three different datasets

[`examples/flow_meter.py`](examples/flow_meter.py) runs the repository's flow meter
([`src/netsec/flows.py`](../../src/netsec/flows.py)) over one HTTPS connection with three closing rules,
then over a capture from a duplicating mirror port, then over one flow of each class:

```console
1. One HTTPS connection, 11 packets, under three closing rules
   first_fin  -> 3 flow(s)
                  5 fwd + 4 bwd packets  [S SA A PA PA PA PA A FA]
                  1 fwd + 0 bwd packets  [FA]
                  1 fwd + 0 bwd packets  [A]
   both_fins  -> 2 flow(s)
                  5 fwd + 5 bwd packets  [S SA A PA PA PA PA A FA FA]
                  1 fwd + 0 bwd packets  [A]
   connection -> 1 flow(s)
                  6 fwd + 5 bwd packets  [S SA A PA PA PA PA A FA FA A]

2. The same connection seen through a mirror port that duplicates every packet
                  fwd pkts fwd bytes   pkts/s IAT mean (us)
   clean                 6       300       81         13650
   mirrored             12       600      161          6500
   de-duplicated         6       300       81         13650

3. One flow per class, as a classifier sees it
                   proto       fwd       bwd   fwd len   bwd len  dur (us)   win fwd   win bwd
   benign web          6         6        20        75      1250    316500      8192     65535
   benign DNS         17         1         1        41       229     29577        -1        -1
   SYN flood           6         1         0         0         0         0     29200        -1
   UDP flood          17       400         0      1024         0    118205        -1        -1
   DNS refl.          17       120         0      1472         0     58535        -1        -1
```

Part 1 is not hypothetical. Engelen, Rimmer & Joosen (2021) showed that CICFlowMeter ends a TCP flow
at the *first* FIN, so one connection becomes several records, and the short pieces after the first
FIN, with no handshake and almost no data, are labelled as if they were flows of their own.
Classifiers can then learn to recognise such artefacts rather than attacks. Rosay et al. (2022)
found further errors in CICFlowMeter's features, and Lanvin et al. (2023) found packets recorded
twice in a CIC capture, which inflate exactly the counts and rates shown in part 2. These datasets
are the benchmarks of the field, so their flaws travel into hundreds of published results.

The lesson for anyone who builds or uses flow datasets: **the flow meter is part of the
experiment**. Its rules must be written down, and two sets of flows (say, real and synthetic) can
only be compared if the same meter, with the same rules, produced both.

Part 3 shows the flow shapes of lecture 2 as numbers. Two details matter for classifiers: features
like `Init_Win_bytes_backward` take a placeholder (-1) when they do not apply, and one-packet flows
have a duration of zero, which makes rate features (`Flow Packets/s`) infinite. Every pipeline
needs a rule for both.

## 5. Anomaly detection

An anomaly detector models normal behaviour and alerts on departures from it. The simplest models are
**thresholds** ("more than 1,000 SYNs per second"), then statistics of a baseline (mean and standard
deviation, moving averages such as EWMA), then sequential tests such as **CUSUM**, then learned
models (clustering, one-class classifiers, autoencoders).

### Example 3: catching a low-rate SYN flood with CUSUM

Wang, Zhang & Shin (2002) noticed that in normal traffic SYNs and FINs pair up, because connections
that open also close, so *SYN − FIN* stays near zero at every hour, while a SYN flood adds SYNs
without FINs. Their detector applies the CUSUM test (Page, 1954) to that difference, normalised by
the FIN rate. [`examples/cusum_syn_flood.py`](examples/cusum_syn_flood.py) hides two 10-minute floods
of 3 SYNs per second in a day whose normal SYN count varies sixfold:

```console
One day in 20 s bins; normal SYNs per bin range from 31 to 342.
Two 10-minute floods add 60 SYNs per bin (3 per second).

1. Fixed thresholds on the SYN count
   threshold 343 (no false alarm) false-alarm bins    0   attack bins flagged 25/60   03:00 (quiet): missed, 14:00 (busy): after 0 s
   threshold 100 (catch the night) false-alarm bins 3014   attack bins flagged 59/60   03:00 (quiet): after 0 s, 14:00 (busy): after 0 s

2. CUSUM on the normalised SYN - FIN difference
   CUSUM a = 0.1, h = 0.5       false-alarm bins    0   attack bins flagged 35/60   03:00 (quiet): after 0 s, 14:00 (busy): after 80 s
```

A fixed threshold must choose between missing the night flood and drowning in false alarms. CUSUM
watches a quantity that is stable whatever the load, and accumulates small deviations until they
become convincing, so it catches both floods, at the cost of a delay at the busy hour, where the
flood is small relative to the traffic.

Why, then, is anomaly detection not the standard? Sommer & Paxson (2010) gave the classic answer:
network traffic is **diverse and changes constantly** (new applications, backups, software updates),
so "unusual" is common and almost never malicious; every false alarm costs analyst time; a
statistical alarm rarely explains *what* happened; and an attacker can stay within normal bounds or
slowly shift the baseline. CUSUM works here because it targets one well-understood invariant of one
attack. General-purpose anomaly detection remains an open problem.

## 6. Machine-learning intrusion detection

The dominant research approach treats detection as **supervised classification**: collect labelled
traffic, compute flow features, train a classifier, and let it label new flows.

```mermaid
flowchart LR
    A[packets] --> B[flow meter]
    B --> C[flow features]
    C --> D[scaling]
    D --> E[classifier]
    E --> F{class}
    F -->|benign| G[log]
    F -->|attack class| H[alert]
```

The classifiers used for flows (logistic regression, decision trees, random forests, gradient-boosted
trees, neural networks) are the subject of the companion repository
[`ml-for-intrusion-detection`](https://github.com/Gael-Majestic/ml-for-intrusion-detection). On
tabular data like flow records, tree ensembles are usually the strongest.

### The datasets

Supervised learning needs labelled traffic, and real traffic with reliable labels is almost never
published (section 9). The field therefore relies on datasets generated on laboratory testbeds:

| Dataset | Origin | Known problems |
|---|---|---|
| DARPA 1998/1999, **KDD Cup 99** | MIT Lincoln Laboratory, US Air Force network simulation | artificial background traffic, artefacts that give away attacks (McHugh, 2000); massive duplication of records (Tavallaee et al., 2009, who released the de-duplicated **NSL-KDD**) |
| **UNSW-NB15** (2015) | UNSW Canberra, IXIA traffic generator | synthetic attack mix |
| **CIC-IDS2017**, **CSE-CIC-IDS2018** | Canadian Institute for Cybersecurity, scripted user profiles and attacks | flow-construction and labelling errors (Engelen et al., 2021; Rosay et al., 2022; Lanvin et al., 2023) |
| **CIC-DDoS2019** | CIC, reflection and flooding DDoS attacks over two capture days | built with the same flow meter as CIC-IDS2017 |

### Example 4: a flow classifier, on its own day and on another

[`examples/ml_flow_classifier.py`](examples/ml_flow_classifier.py) runs the whole pipeline: it
generates two capture days of the four classes of lecture 2, extracts flows, scales the 17 features,
trains a random forest on part of day 1, and tests it twice. On day 2 the attack tools are configured
slightly differently: the SYN tool retransmits, the UDP flood uses smaller datagrams, and the DNS
answers are larger.

```console
Day 1: 1200 flows; day 2: 1200 flows; 17 features each

Random forest trained on 70% of day 1
   tested on the rest of day 1 macro-F1 1.000   recall benign 1.00  syn 1.00  udp 1.00  dns 1.00
   tested on day 2            macro-F1 0.667   recall benign 1.00  syn 0.00  udp 1.00  dns 1.00

Features the forest relies on most: Fwd Packet Length Mean (0.11), Flow Packets/s (0.11), Flow Bytes/s (0.11), Fwd Packet Length Max (0.10)
Day-2 SYN-flood flows were classified as: dns 300
```

A perfect score on a random split of one day is the norm in published IDS results, and this output
shows why it means little. Flows from one attack session are near-copies of each other, so the test
split contains near-copies of the training flows. On day 2 every retransmitting SYN flood, three
empty TCP packets over three seconds, is labelled *DNS reflection*. The forest never needed the
`Protocol` feature to separate the classes of day 1 (packet sizes and rates were enough), so nothing
it learned says that a TCP flow cannot be a DNS answer. A model's behaviour outside the data it was
trained on is not "approximately right"; it can be arbitrary. D'hooge et al. (2020) found the same at
the scale of datasets: classifiers that score near-perfectly within one dataset generalise poorly to
another, so results within one dataset are likely to overestimate real performance.

### Pitfalls

Arp et al. (2022) reviewed 30 papers from top security venues and found ten pitfalls of machine
learning for security to be widespread. For IDS work:

| Pitfall | In network intrusion detection |
|---|---|
| Sampling bias | lab traffic does not represent real networks |
| Label inaccuracy | flows labelled by time window or address, including the artefacts of section 4 |
| Data snooping | design choices (features, thresholds, hyperparameters) tuned on the test set |
| Spurious correlations | the model learns a testbed artefact (a TTL, a window size, a capture duplicate), not the attack |
| Biased parameter selection | thresholds fixed with knowledge of the test data |
| Inappropriate baseline | no comparison with a simple model or a signature |
| Inappropriate performance measures | accuracy on imbalanced classes (section 7) |
| Base rate fallacy | ignoring how rare attacks are in deployment (section 7) |
| Lab-only evaluation | never tested on another network or day (example 4) |
| Inappropriate threat model | ignoring an attacker who adapts (section 8) |

## 7. Evaluating an IDS

From the four outcomes of section 1:

- **Detection rate** (recall, true-positive rate) = TP / (TP + FN): the share of attacks caught.
- **False-alarm rate** (false-positive rate) = FP / (FP + TN): the share of benign traffic flagged.
- **Precision** = TP / (TP + FP): the share of alerts that are real.
- **F1** = the harmonic mean of precision and recall. With several classes, **macro-F1** averages F1
  over the classes with equal weight, so a rare class counts as much as a common one; reporting
  **recall per class** as well shows which attack is being missed.
- **ROC curve**: detection rate against false-alarm rate as the alert threshold moves.

### Example 5: the base-rate fallacy

[`examples/base_rate_fallacy.py`](examples/base_rate_fallacy.py), after Axelsson (2000):

```console
Detector: detection rate (TPR) 99%, false-alarm rate (FPR) 0.1%

1. Same detector, two test sets
   balanced lab set, 10,000 + 10,000 flows:  9,900 true,     10 false alarms, precision 99.9%
   one day, 10 million flows, 100 attacks:      99 true, 10,000 false alarms, precision 1.0%

2. What false-alarm rate makes half the alarms real on that day?
   FPR = 9.9e-06, i.e. about one false alarm per 101,009 benign flows

3. Accuracy hides everything on rare attacks
   a 'detector' that never raises an alarm is 99.999% accurate
   its recall on the attack class is 0, so its macro-F1 over the two classes is at most 0.5
```

The detector did not change between the two lines of part 1; the base rate did. In operation, attacks
are rare, so even a tiny false-alarm rate produces far more false alarms than real ones, and analysts
learn to ignore the alerts. Axelsson concluded that the false-alarm rate, not the detection rate, is
the limiting factor of intrusion detection.

This also tells you what a score on a balanced laboratory test set measures: whether the classes
*can be told apart* from the features. It does not predict alert precision on a real network. Both
questions are legitimate; a study must say which one it answers.

## 8. Evasion, encryption and drift

**Insertion and evasion.** Ptacek & Newsham (1998) showed that a NIDS which reassembles traffic
differently from the target host can be fooled: *insertion* packets are accepted by the IDS but
never reach or are rejected by the host; *evasion* packets are accepted by the host but ignored by
the IDS. Ambiguities include TTLs, overlapping TCP segments and IP fragments (operating systems
resolve overlaps differently), checksums and timeouts.

### Example 6: insertion with a short TTL

[`examples/insertion_evasion.py`](examples/insertion_evasion.py)

```console
Segments as they pass the sensor:
   offset  0  ttl 60  b'GET /etc/pa'
   offset 11  ttl  1  b'X'
   offset 11  ttl 60  b'sswd HTTP/1.1\r\n\r\n'

naive sensor reassembles      b'GET /etc/paXswd HTTP/1.1\r\n\r\n'      alert: False
the server receives           b'GET /etc/passwd HTTP/1.1\r\n\r\n'      attack delivered: True
TTL-aware sensor reassembles  b'GET /etc/passwd HTTP/1.1\r\n\r\n'      alert: True
```

The decoy byte expires at the router behind the sensor, so the IDS and the server read different
requests. The defences are **traffic normalisation** (Handley, Paxson & Kreibich, 2001), which
rewrites ambiguous traffic into one interpretation before it reaches the hosts, and **target-based
reassembly**, which applies the overlap policy of each destination's operating system (Snort's and
Suricata's stream and defragmentation policies).

**Encryption.** TLS 1.3 and QUIC hide payloads and most of the handshake. A NIDS sees addresses,
ports, sizes, timings, flags and the server name (until Encrypted Client Hello hides it too).
Detection moves towards flow features and towards endpoints, where traffic is decrypted.

**Adversarial machine learning.** A classifier's decision depends on features an attacker controls:
padding packets, changing rates, adding delays. An attacker who knows or probes the model can shape
traffic to fall on the benign side of the boundary, while keeping the attack working.

**Concept drift.** Normal traffic and attacks both change over time, so a model trained last year
degrades. Detectors need retraining on fresh labelled data, which brings us to the central problem.

## 9. The data problem

Everything in sections 6 to 8 points the same way: ML detectors need **realistic, recent, correctly
labelled traffic from the networks they will protect**. That is exactly the data organisations cannot
share:

- **Privacy and law.** Traffic records reveal who communicated with whom and when. IP addresses and
  traffic patterns can identify people, and may be personal information under data-protection laws
  such as South Africa's POPIA and the EU's GDPR.
- **Security.** Traces reveal internal addresses, services, software versions and weaknesses.
- **Anonymisation is weaker than it looks.** Removing or scrambling addresses keeps the structure of
  the traffic, and that structure can be matched back to hosts (lecture 5).

The alternatives each have a cost. **Laboratory datasets** (section 6) are shareable but artificial
and flawed. **Network simulators** such as NS-3 produce protocol-correct traffic, but it resembles a
real organisation's traffic only as far as someone has studied that traffic to configure the
simulator, which is the privacy problem again. **Generative models** (GANs, diffusion models) trained
on real traffic can leak their training records unless they are trained with **differential
privacy** (DP), and DP training (DP-SGD) lowers their quality; NetShare (Yin et al., 2022) is a
well-known example of this route. And a generative model outputs feature values as numbers, so
nothing guarantees that a synthetic flow is one a real network could produce: a "UDP" flow with a
TCP window, or a packet larger than the IP maximum.

**Differential privacy** (see [`differential-privacy-study`](https://github.com/Gael-Majestic/differential-privacy-study))
gives a mathematical guarantee: anything released is almost equally likely whether or not any one
record was in the private data, with "almost" measured by the privacy budget ε.

## 10. How this connects to my research

My planned master's study asks a question that sits at the end of this lecture: **at which privacy
budgets, and with how much private traffic, can a network simulator steered by private flows under
differential privacy generate synthetic flows that are useful for training machine-learning
intrusion detectors?**

The method combines two ideas:

- **Private Evolution** (PE; Lin et al., 2024) generates DP synthetic data without training a model
  on the private data. A generator proposes candidates; each private record votes for its nearest
  candidate; Gaussian noise is added to the vote counts; and the winners are varied to make the next
  round's candidates. Only the noisy counts touch the private data, so the DP guarantee follows from
  the Gaussian mechanism and composition over rounds.
- **Sim-PE** (Lin et al., 2025) showed that the generator can be a **simulator** whose parameters are
  varied, rather than a foundation model. In my study the simulator is **NS-3**, so every synthetic
  flow comes from simulated protocol exchanges and is, by construction, a flow a network can produce.

```mermaid
flowchart LR
    P[(private captures)] --> M1[flow meter] --> V
    S[NS-3 simulates candidate exchanges] --> M2[same flow meter] --> V[each private flow votes for its nearest candidate]
    V --> N[Gaussian noise on the vote counts]
    N --> R[keep and vary the winning settings]
    R -->|next round| S
    R -->|after the last round| T[synthetic flows] --> C[train classifiers] --> E[test on real flows]
```

How each part of this lecture appears in the study:

| Lecture idea | In the study |
|---|---|
| Attack classes and flow shapes (lecture 2, §4 here) | four classes of CIC-DDoS2019: benign traffic, SYN flood, UDP flood, DNS reflection, all transport-layer behaviour that NS-3 can simulate |
| The flow meter is part of the experiment (§4, example 2) | one documented flow extractor computes both the real and the synthetic flows; the real flows are re-extracted from the official packet captures instead of taken from the published CSV files, duplicated capture packets are removed, and how well the re-extracted flows match the published labels is measured |
| Fragmentation (lecture 2, example 2) | the simulator models IP fragmentation, because DNS reflection answers arrive as fragments |
| Features and scaling (example 4) | 17 CICFlowMeter-style features, each with a written definition, scaled with fixed caps from protocol limits rather than from the data, so the scaling itself reveals nothing about the private flows |
| ML-based IDS (§6) | five classifiers that learn in different ways (logistic regression, decision tree, random forest, XGBoost, multi-layer perceptron) serve as measuring instruments: if synthetic flows can train all of them, the conclusion does not rest on one model |
| Evaluation (§7) | **train on synthetic, test on real**: classifiers trained on synthetic flows are scored on real flows they never saw, with macro-F1 and recall per class, plus checks that every synthetic flow is internally consistent and respects protocol limits |
| Generalisation (example 4) | a second capture day tests whether conclusions carry over beyond the day the private data came from |
| Pitfalls (§6) | design choices are made on a separate validation set treated as public, never on test data; simple reference methods (the simulator without the private vote, and real data without privacy) bound the results from below and above |
| Base rates (§7) | the test sets are balanced across classes, so the study measures whether synthetic flows can teach a classifier to *tell the classes apart*, not the alert precision of a deployed IDS |
| The data problem (§9) | the guarantee is DP per flow: the released synthetic flows are almost equally likely whether or not any one private flow was used |

The study's code is in a separate repository; its results will be reported in the thesis.

## Key takeaways

- An IDS alerts, an IPS blocks. NIDS, wireless, NBA and HIDS each see what the others miss; sensor
  placement decides what any of them can see.
- Signatures are precise and blind to the new; anomaly detection sees the new and drowns in the
  unusual; ML classifiers learn known attacks statistically.
- Normalise before matching: encodings, overlaps and TTLs let attackers show the IDS a different
  stream from the host's.
- Flow records summarise traffic for scale and encryption. The flow meter's rules (direction, end of
  flow, duplicates) define the dataset; known flaws in CIC datasets come from exactly these rules.
- Near-perfect scores on a random split of one lab dataset say little; test on another day, network
  or dataset, and avoid the pitfalls of Arp et al.
- Attacks are rare in operation: the false-alarm rate decides whether an IDS is usable.
- ML detection needs shared, realistic, labelled traffic that organisations cannot share; DP synthetic
  traffic is one way out, and my study tests a simulator-based version of it.

## Exercises

1. Write a Suricata-style rule for the DNS reflection attack of lecture 2, using only header fields,
   `dsize` (payload size) and a threshold. What legitimate traffic would it also flag?
2. In `signature_engine.py`, add a request for `/static/%2e%2e/%2e%2e/etc/passwd`. Which rules catch
   it? Then try a double-encoded `%252f`. What would the web server do with it, and what should the
   IDS do?
3. Change `flow_meter.py` so the mirror port copies only the client's packets twice (a common SPAN
   configuration). Which features change, and how would a classifier trained on such captures
   behave on a clean network?
4. In `cusum_syn_flood.py`, make the flood 1 SYN per second. Find the smallest `a` that keeps the day
   free of false alarms. How long does detection take now?
5. In `ml_flow_classifier.py`, add the retransmitting SYN flood to the training data of day 1. Does
   the day-2 SYN recall recover? Which other day-2 change would you also have to anticipate, and is
   anticipating changes a solution?
6. A vendor reports "99.9% accuracy on CIC-IDS2017". List the questions you would ask before
   deploying their product, using sections 4, 6 and 7.
7. Explain in your own words why a synthetic flow generated by a simulator cannot be "invalid" in the
   way a GAN's output can, and what it can still get wrong.

## References

**Standards and tools**

- Scarfone, K. & Mell, P. 2007. *Guide to Intrusion Detection and Prevention Systems (IDPS)*. NIST SP
  800-94. <https://csrc.nist.gov/pubs/sp/800/94/final>
- Suricata documentation, *Rules*: <https://docs.suricata.io/en/latest/rules/intro.html>
- Snort 3 documentation: <https://docs.snort.org/>
- Zeek documentation: <https://docs.zeek.org/en/current/>
- RFC 3954, *Cisco Systems NetFlow Services Export Version 9*: <https://www.rfc-editor.org/rfc/rfc3954>
- RFC 7011, *Specification of the IPFIX Protocol*: <https://www.rfc-editor.org/rfc/rfc7011>
- RFC 5103, *Bidirectional Flow Export Using IPFIX*: <https://www.rfc-editor.org/rfc/rfc5103>
- CICFlowMeter: <https://github.com/ahlashkari/CICFlowMeter>

**Foundations of intrusion detection**

- Anderson, J. P. 1980. *Computer Security Threat Monitoring and Surveillance*. James P. Anderson Co.
- Denning, D. E. 1987. An intrusion-detection model. *IEEE Transactions on Software Engineering*,
  SE-13(2): 222–232. <https://doi.org/10.1109/TSE.1987.232894>
- Roesch, M. 1999. Snort: lightweight intrusion detection for networks. *13th USENIX LISA Conference*.
  <https://www.usenix.org/conference/lisa-99/snort-lightweight-intrusion-detection-networks>
- Paxson, V. 1999. Bro: a system for detecting network intruders in real-time. *Computer Networks*,
  31(23–24): 2435–2463. <https://doi.org/10.1016/S1389-1286(99)00112-7>
- Ptacek, T. H. & Newsham, T. N. 1998. *Insertion, Evasion, and Denial of Service: Eluding Network
  Intrusion Detection*. Secure Networks, Inc.
- Handley, M., Paxson, V. & Kreibich, C. 2001. Network intrusion detection: evasion, traffic
  normalization, and end-to-end protocol semantics. *10th USENIX Security Symposium*.
  <https://www.usenix.org/conference/10th-usenix-security-symposium/network-intrusion-detection-evasion-traffic-normalization>
- Axelsson, S. 2000. The base-rate fallacy and the difficulty of intrusion detection. *ACM
  Transactions on Information and System Security*, 3(3): 186–205. <https://doi.org/10.1145/357830.357849>
- Page, E. S. 1954. Continuous inspection schemes. *Biometrika*, 41(1/2): 100–115.
  <https://doi.org/10.2307/2333009>
- Wang, H., Zhang, D. & Shin, K. G. 2002. Detecting SYN flooding attacks. *IEEE INFOCOM*.
  <https://doi.org/10.1109/INFCOM.2002.1019404>
- Sommer, R. & Paxson, V. 2010. Outside the closed world: on using machine learning for network
  intrusion detection. *IEEE Symposium on Security and Privacy*. <https://doi.org/10.1109/SP.2010.25>

**Datasets and their problems**

- McHugh, J. 2000. Testing intrusion detection systems: a critique of the 1998 and 1999 DARPA
  intrusion detection system evaluations as performed by Lincoln Laboratory. *ACM TISSEC*, 3(4):
  262–294. <https://doi.org/10.1145/382912.382923>
- Tavallaee, M., Bagheri, E., Lu, W. & Ghorbani, A. A. 2009. A detailed analysis of the KDD CUP 99
  data set. *IEEE CISDA*. <https://doi.org/10.1109/CISDA.2009.5356528>
- Moustafa, N. & Slay, J. 2015. UNSW-NB15: a comprehensive data set for network intrusion detection
  systems. *MilCIS*. <https://doi.org/10.1109/MilCIS.2015.7348942>
- Sharafaldin, I., Lashkari, A. H. & Ghorbani, A. A. 2018. Toward generating a new intrusion
  detection dataset and intrusion traffic characterization. *ICISSP*. <https://doi.org/10.5220/0006639801080116>
- Sharafaldin, I., Lashkari, A. H., Hakak, S. & Ghorbani, A. A. 2019. Developing realistic
  distributed denial of service (DDoS) attack dataset and taxonomy. *ICCST*.
  <https://doi.org/10.1109/CCST.2019.8888419>
- Engelen, G., Rimmer, V. & Joosen, W. 2021. Troubleshooting an intrusion detection dataset: the
  CICIDS2017 case study. *IEEE Security and Privacy Workshops (SPW)*: 7–12.
  <https://doi.org/10.1109/SPW53761.2021.00009>
- Rosay, A., Cheval, E., Carlier, F. & Leroux, P. 2022. Network intrusion detection: a comprehensive
  analysis of CIC-IDS2017. *ICISSP*: 25–36. <https://doi.org/10.5220/0010774000003120>
- Lanvin, M., Gimenez, P.-F., Han, Y., Majorczyk, F., Mé, L. & Totel, E. 2023. Errors in the
  CICIDS2017 dataset and the significant differences in detection performances it makes. *CRiSIS
  2022*, LNCS 13857. <https://doi.org/10.1007/978-3-031-31108-6_2>
- D'hooge, L., Wauters, T., Volckaert, B. & De Turck, F. 2020. Inter-dataset generalization strength of
  supervised machine learning methods for intrusion detection. *Journal of Information Security and
  Applications*, 54: 102564. <https://doi.org/10.1016/j.jisa.2020.102564>
- Arp, D. et al. 2022. Dos and don'ts of machine learning in computer security. *31st USENIX Security
  Symposium*. <https://www.usenix.org/conference/usenixsecurity22/presentation/arp>

**Synthetic traffic and privacy**

- Yin, Y. et al. 2022. Practical GAN-based synthetic IP header trace generation using NetShare. *ACM
  SIGCOMM*. <https://doi.org/10.1145/3544216.3544251>
- Lin, Z., Gopi, S., Kulkarni, J., Nori, H. & Yekhanin, S. 2024. Differentially private synthetic data
  via foundation model APIs 1: images. *ICLR*. <https://arxiv.org/abs/2305.15560>
- Lin, Z., Baltrusaitis, T., Wang, W. & Yekhanin, S. 2025. Differentially private synthetic data via
  APIs 3: using simulators instead of foundation model. <https://arxiv.org/abs/2502.05505>
- Esteban, C., Hyland, S. L. & Rätsch, G. 2017. Real-valued (medical) time series generation with
  recurrent conditional GANs. <https://arxiv.org/abs/1706.02633> (origin of "train on synthetic, test
  on real")
- Riley, G. F. & Henderson, T. R. 2010. The ns-3 network simulator. In *Modeling and Tools for Network
  Simulation*, Springer. Documentation: <https://www.nsnam.org/documentation/>
