"""Lecture 1, example 2: Diffie-Hellman key exchange, and the man in the middle it cannot stop alone.

1. The textbook exchange with p = 23, g = 5. Alice and Bob agree on a secret, sending only public
   values. With numbers this small an eavesdropper finds the secret by trying every exponent.
2. The same exchange with a 127-bit prime. Trying every exponent is now out of reach (real systems
   use 2048-bit groups, RFC 7919, or elliptic curves such as X25519, RFC 7748).
3. Mallory sits on the path and runs one exchange with each side. Both sides end up with a key, and
   Mallory knows both. Nothing in the numbers reveals her.
4. The fix is authentication. Here each side proves with an HMAC over the exchanged values that it
   holds a pre-shared key; TLS 1.3 does the same with a certificate and a signature (CertificateVerify).

Run:  python lectures/01-security-foundations/examples/key_exchange_mitm.py
"""

from __future__ import annotations

import hashlib
import hmac
import random

TOY_P, TOY_G = 23, 5
P, G = 2**127 - 1, 3  # a Mersenne prime: fine for a demonstration, far too small for real use


class Party:
    def __init__(self, name: str, rng: random.Random, p: int = P, g: int = G) -> None:
        self.name, self.p = name, p
        self._secret = rng.randrange(2, p - 1)
        self.public = pow(g, self._secret, p)

    def shared(self, other_public: int) -> int:
        return pow(other_public, self._secret, self.p)


def brute_force_log(public: int, g: int, p: int) -> int:
    return next(x for x in range(1, p) if pow(g, x, p) == public)


def proof(psk: bytes, *publics: int) -> bytes:
    return hmac.new(psk, b"|".join(str(v).encode() for v in publics), hashlib.sha256).digest()


def main() -> None:
    print("1. Textbook exchange, p = 23, g = 5 (a = 4, b = 3)")
    a, b = 4, 3
    A, B = pow(TOY_G, a, TOY_P), pow(TOY_G, b, TOY_P)
    print(f"   Alice sends A = 5^4 mod 23 = {A}; Bob sends B = 5^3 mod 23 = {B}")
    print(f"   Alice computes B^a = {pow(B, a, TOY_P)}; Bob computes A^b = {pow(A, b, TOY_P)}")
    found = brute_force_log(A, TOY_G, TOY_P)
    print(f"   Eve tries exponents until 5^x = {A}: x = {found}, so she computes the secret {pow(B, found, TOY_P)}")
    assert (A, B) == (4, 10) and pow(B, a, TOY_P) == pow(A, b, TOY_P) == 18
    assert pow(B, found, TOY_P) == 18, "with a tiny group the eavesdropper wins"

    print("\n2. The same exchange with a 127-bit prime")
    rng = random.Random(7)
    alice, bob = Party("Alice", rng), Party("Bob", rng)
    key_a, key_b = alice.shared(bob.public), bob.shared(alice.public)
    print(f"   both sides hold the same {key_a.bit_length()}-bit value; Eve would need up to 2^127 tries")
    assert key_a == key_b

    print("\n3. Mallory in the middle replaces each public value with her own")
    mallory_to_alice, mallory_to_bob = Party("M1", rng), Party("M2", rng)
    alice_key = alice.shared(mallory_to_alice.public)  # Alice believes this came from Bob
    bob_key = bob.shared(mallory_to_bob.public)  # Bob believes this came from Alice
    m_knows = {mallory_to_alice.shared(alice.public), mallory_to_bob.shared(bob.public)}
    print(
        f"   Alice and Bob hold different keys ({alice_key != bob_key}), Mallory knows both ({ {alice_key, bob_key} == m_knows })"
    )
    print("   Mallory decrypts with one key and re-encrypts with the other: both sides see a working channel")
    assert alice_key != bob_key and {alice_key, bob_key} == m_knows

    print("\n4. Authenticated exchange: each side proves it holds the pre-shared key")
    psk = b"configured on both routers in advance"
    # Bob signs the values he saw. Alice checks the proof against the values she saw.
    bob_saw = (mallory_to_bob.public, bob.public)
    alice_saw = (alice.public, mallory_to_alice.public)
    honest = hmac.compare_digest(proof(psk, *bob_saw), proof(psk, *alice_saw))
    print(f"   under attack, Bob's proof matches what Alice saw: {honest}  -> Alice aborts")
    without_mallory = hmac.compare_digest(proof(psk, alice.public, bob.public), proof(psk, alice.public, bob.public))
    print(f"   without Mallory the proofs match: {without_mallory}")
    assert not honest and without_mallory
    forged = proof(b"Mallory's guess", *alice_saw)
    assert not hmac.compare_digest(forged, proof(psk, *alice_saw)), "Mallory cannot make a proof without the key"


if __name__ == "__main__":
    main()
