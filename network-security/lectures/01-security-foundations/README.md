# Lecture 1 · Security foundations

## Learning goals

By the end of this lecture you can:

1. state what network security protects, using **confidentiality, integrity and availability**, and
   tell a threat, a vulnerability and a risk apart;
2. describe an attacker with a **threat model**, and classify threats with **STRIDE**;
3. explain **defence in depth** and **least privilege**, and where detection fits next to prevention;
4. say what each cryptographic building block gives you (**hash, MAC, encryption, key exchange,
   signature, certificate**) and what it does not;
5. explain why an unauthenticated key exchange falls to a **man in the middle**, and how TLS stops it.

## 1. What network security protects

Security starts with a question: *what must not happen?* The classic answer has three parts, the
**CIA triad**:

| Property | Means | Violated by, on a network |
|---|---|---|
| **Confidentiality** | only the intended parties can read the data | sniffing an unencrypted login, a stolen backup |
| **Integrity** | data cannot be changed without detection | altering a payment order in transit, DNS spoofing |
| **Availability** | the service works when it is needed | a SYN flood, a DNS reflection attack (lecture 2) |

Two more are often added: **authenticity** (you know who you are talking to) and **accountability**
(actions can be traced to whoever performed them, which needs logs, lecture 5).

Three words that are often mixed up:

- a **vulnerability** is a weakness: an unpatched service, a default password, a flat network;
- a **threat** is someone or something that could exploit it: a botnet, a careless insider;
- **risk** combines the two with the harm: how *likely* is the threat to exploit the weakness, and
  what is the *impact* if it does? Risk is what you manage; you will never remove it all.

## 2. Thinking like an attacker

A **threat model** states who the attacker is and what they can do. Without one, "secure" has no
meaning: a home router is secure against a teenager and not against a nation state.

The standard model for network protocols is the **Dolev-Yao attacker** (Dolev & Yao, 1983): the
attacker *is* the network. They can read every packet, drop it, delay it, replay it, and inject
packets of their own with any source address. They cannot break the mathematics of good
cryptography. Every protocol in this course should be judged against this attacker. A protocol that
only works if nobody changes packets in transit (plain DNS, ARP, the original NTP) is a protocol
that can be attacked.

**STRIDE** (Microsoft's threat-modelling method) names six kinds of threat, each the opposite of a
property you want:

| Threat | Violates | Network example |
|---|---|---|
| **S**poofing | authenticity | ARP spoofing; forged source IPs in a reflection attack |
| **T**ampering | integrity | changing packets in transit; DNS cache poisoning |
| **R**epudiation | accountability | an action with no log entry, so nobody can prove who did it |
| **I**nformation disclosure | confidentiality | sniffing; a misconfigured service that leaks data |
| **D**enial of service | availability | SYN flood, UDP flood, amplification |
| **E**levation of privilege | authorisation | a compromised laptop used to reach the server network |

To use STRIDE, draw how data flows through the system (clients, servers, the links between them,
the trust boundaries where data crosses from one zone to another), then ask the six questions at
every element and boundary.

## 3. Defence in depth, least privilege, and detection

No single control is perfect, so you layer them: **defence in depth**. A perimeter firewall, then
segmentation inside the network (lecture 3), then hardened hosts, then encryption, then monitoring.
An attacker must defeat every layer; a defender only needs one to hold, *or to notice*.

**Least privilege** says every user, host and service gets only the access it needs. On a network
that means a printer cannot reach the payroll database, because no business process needs it to.

The NIST Cybersecurity Framework 2.0 groups security activities into six functions: **Govern,
Identify, Protect, Detect, Respond, Recover**. Most of a beginner's attention goes to *Protect*
(firewalls, passwords, encryption). This course spends its longest lecture on *Detect*, for a simple
reason: protection fails eventually, and an attack you never see continues for months. Intrusion
detection systems (lecture 4) are the main tool of *Detect*.

## 4. Cryptographic building blocks

Cryptography is how a protocol survives a Dolev-Yao attacker. Each tool gives one specific
guarantee, and many real attacks come from using one where another was needed.

| Tool | Gives | Does **not** give | Examples |
|---|---|---|---|
| Hash | a fixed-size fingerprint; any change gives a different digest | protection against deliberate change (anyone can recompute it) | SHA-256 |
| MAC | integrity *and* authenticity between parties sharing a key | freshness: a recorded message stays valid | HMAC-SHA256 (RFC 2104) |
| Symmetric encryption (AEAD) | confidentiality and integrity with a shared key | a way to agree on that key | AES-GCM, ChaCha20-Poly1305 |
| Key exchange | a shared secret from public messages | knowledge of *who* is on the other end | Diffie-Hellman, X25519 |
| Signature | proof that the holder of a private key approved the data | trust that the key belongs to who you think | ECDSA, Ed25519, RSA-PSS |
| Certificate | a CA's signed statement that a public key belongs to a name | protection if the CA or the private key is compromised | X.509 in TLS |

### Example 1: hash versus MAC versus replay

[`examples/integrity_and_hmac.py`](examples/integrity_and_hmac.py) sends a payment order across a
hostile network:

```console
1. Accidental change: a hash detects it
   sent     b'pay R1500 to account 4471'  sha256 7c55c03e5eacf227...
   received b'paY R1500 to account 4471'  sha256 7a62b69f7f0f19e1...
   one flipped bit changed 131 of 256 digest bits (the avalanche effect)

2. Deliberate change: a hash does not stop it, an HMAC does
   attacker sends b'pay R9500 to account 9999' with a freshly computed sha256 -> receiver's check passes
   with an HMAC, the forged order needs a tag; a guess is accepted: False

3. Replay: the HMAC is valid, the sequence number rejects it
   first delivery accepted: True
   same bytes replayed accepted: False
```

Three lessons. A hash detects *accidents*, not attackers. A MAC stops an attacker who lacks the key,
but it says nothing about *when* the message was sent, so protocols add sequence numbers, nonces or
timestamps inside the authenticated data (TLS, IPsec and Kerberos all do). And the code compares tags
with `hmac.compare_digest`: an ordinary `==` stops at the first differing byte, and the time it takes
can leak how much of a forged tag was right.

## 5. Key exchange and the man in the middle

Diffie and Hellman (1976) showed how two parties can agree on a secret while an eavesdropper sees
everything they send. Each picks a secret exponent (*a*, *b*) and publishes *g^a mod p* and
*g^b mod p*; each raises the other's value to their own secret and gets *g^ab mod p*. Recovering
*a* from *g^a mod p* is the **discrete logarithm problem**, infeasible for large groups.

### Example 2: the exchange, an eavesdropper, and a man in the middle

[`examples/key_exchange_mitm.py`](examples/key_exchange_mitm.py)

```console
1. Textbook exchange, p = 23, g = 5 (a = 4, b = 3)
   Alice sends A = 5^4 mod 23 = 4; Bob sends B = 5^3 mod 23 = 10
   Alice computes B^a = 18; Bob computes A^b = 18
   Eve tries exponents until 5^x = 4: x = 4, so she computes the secret 18

2. The same exchange with a 127-bit prime
   both sides hold the same 127-bit value; Eve would need up to 2^127 tries

3. Mallory in the middle replaces each public value with her own
   Alice and Bob hold different keys (True), Mallory knows both (True)
   Mallory decrypts with one key and re-encrypts with the other: both sides see a working channel

4. Authenticated exchange: each side proves it holds the pre-shared key
   under attack, Bob's proof matches what Alice saw: False  -> Alice aborts
   without Mallory the proofs match: True
```

Against a *passive* eavesdropper, Diffie-Hellman works as long as the group is large. Against an
*active* attacker it fails completely, because nothing tells Alice that the value she received came
from Bob. The cure is **authentication of the exchange**:

- **TLS 1.3** (RFC 8446): the server sends a certificate, then signs the whole handshake transcript
  (CertificateVerify). Mallory cannot produce that signature, and if she substitutes her own key
  share, the transcript the client checks no longer matches.
- **IPsec IKEv2** (RFC 7296): the peers authenticate with certificates or a pre-shared key, as in
  step 4 of the example.
- **SSH**: the client remembers the server's host key on first use and warns loudly if it changes.

TLS 1.3 also makes every key exchange ephemeral, giving **forward secrecy**: stealing the server's
long-term key later does not decrypt traffic recorded today.

## 6. What encryption means for detection

Encryption protects users, and it also blinds anyone inspecting packets, defenders included. Most
web traffic is now HTTPS or QUIC, so a network IDS often cannot read payloads. What it can still see
is the **metadata**: who talks to whom, when, how much, how fast, and with which TCP flags. That is
exactly what **flow records** summarise (lecture 4), and why machine-learning intrusion detection,
including the study this course supports, works on flow features rather than on payloads.

## Key takeaways

- Security is defined by what must not happen: confidentiality, integrity, availability.
- Risk = likelihood that a threat exploits a vulnerability × impact. You manage it; you do not
  remove it.
- Assume the attacker controls the network (Dolev-Yao). STRIDE gives six questions to ask at every
  trust boundary.
- Layer your defences, give everything least privilege, and plan to *detect* the attacks that get
  through.
- Hash ≠ MAC ≠ signature. A MAC needs freshness; key exchange needs authentication.

## Exercises

1. A web shop stores card numbers encrypted with AES, and the key is in a configuration file on the
   same server. Which CIA property does the encryption protect, against which attacker, and against
   which attacker does it fail?
2. Apply STRIDE to a DHCP server on an office LAN (DHCP is [lecture 7](../../../lectures/07-dhcp/README.md) of the networking course).
   Give one threat per letter, or argue that a letter does not apply.
3. In `integrity_and_hmac.py`, the sequence number is checked *after* the MAC. What could an
   attacker do if the check came first and the receiver stored the number before verifying the tag?
4. Change step 1 of `key_exchange_mitm.py` to p = 467, g = 2. How many tries does Eve need now? Why
   do real systems use 2048-bit groups or elliptic curves instead of simply larger toy primes?
5. Step 4 authenticates with a pre-shared key. What breaks if that key is the same on 500 branch
   routers, and how do certificates solve it?

## References

- NIST, 2024. *The NIST Cybersecurity Framework (CSF) 2.0*. NIST CSWP 29.
  <https://doi.org/10.6028/NIST.CSWP.29>
- Microsoft. *Threat modeling: STRIDE*.
  <https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats>
- Dolev, D. & Yao, A. 1983. On the security of public key protocols. *IEEE Transactions on
  Information Theory*, 29(2): 198–208. <https://doi.org/10.1109/TIT.1983.1056650>
- Diffie, W. & Hellman, M. 1976. New directions in cryptography. *IEEE Transactions on Information
  Theory*, 22(6): 644–654. <https://doi.org/10.1109/TIT.1976.1055638>
- RFC 2104, *HMAC: Keyed-Hashing for Message Authentication*: <https://www.rfc-editor.org/rfc/rfc2104>
- RFC 8446, *The Transport Layer Security (TLS) Protocol Version 1.3*: <https://www.rfc-editor.org/rfc/rfc8446>
- RFC 7296, *Internet Key Exchange Protocol Version 2 (IKEv2)*: <https://www.rfc-editor.org/rfc/rfc7296>
- RFC 7919, *Negotiated Finite Field Diffie-Hellman Ephemeral Parameters for TLS*: <https://www.rfc-editor.org/rfc/rfc7919>
- Python documentation, [`hmac`](https://docs.python.org/3/library/hmac.html),
  [`hashlib`](https://docs.python.org/3/library/hashlib.html),
  [`secrets`](https://docs.python.org/3/library/secrets.html)
