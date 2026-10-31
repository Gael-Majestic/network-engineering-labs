"""Lecture 1, example 1: what a hash, a MAC and a sequence number each protect against.

A bank branch sends payment orders to head office over the network. Three attackers try three things:

1. Noise flips one bit on the way. A SHA-256 digest sent with the message detects it.
2. An attacker on the path changes the amount and recomputes the digest. A plain hash is no defence,
   because anyone can compute it. An HMAC (RFC 2104) mixes in a key the attacker does not have.
3. The attacker records a valid order and sends it again. The HMAC is still correct: integrity is not
   freshness. A sequence number inside the authenticated message stops the replay.

Run:  python lectures/01-security-foundations/examples/integrity_and_hmac.py
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

KEY = secrets.token_bytes(32)  # shared by branch and head office, never sent


def digest(message: bytes) -> bytes:
    return hashlib.sha256(message).digest()


def tag(message: bytes) -> bytes:
    return hmac.new(KEY, message, hashlib.sha256).digest()


class HeadOffice:
    def __init__(self) -> None:
        self.last_seq = 0

    def accept(self, message: bytes, mac: bytes) -> bool:
        # compare_digest takes the same time wherever the first difference is, so response times
        # do not reveal how many leading bytes of a forged tag were right.
        if not hmac.compare_digest(tag(message), mac):
            return False
        seq = int(message.split(b";")[0].removeprefix(b"seq="))
        if seq <= self.last_seq:
            return False  # already processed: a replay
        self.last_seq = seq
        return True


def flip_bit(data: bytes, bit: int) -> bytes:
    out = bytearray(data)
    out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


def main() -> None:
    order = b"pay R1500 to account 4471"

    print("1. Accidental change: a hash detects it")
    noisy = flip_bit(order, 21)
    print(f"   sent     {order!r}  sha256 {digest(order).hex()[:16]}...")
    print(f"   received {noisy!r}  sha256 {digest(noisy).hex()[:16]}...")
    changed_bits = sum(bin(x ^ y).count("1") for x, y in zip(digest(order), digest(noisy), strict=True))
    print(f"   one flipped bit changed {changed_bits} of 256 digest bits (the avalanche effect)")
    assert digest(noisy) != digest(order)
    assert 80 < changed_bits < 176, "about half the digest bits change"

    print("\n2. Deliberate change: a hash does not stop it, an HMAC does")
    forged = b"pay R9500 to account 9999"
    print(f"   attacker sends {forged!r} with a freshly computed sha256 -> receiver's check passes")
    assert digest(forged) == hashlib.sha256(forged).digest(), "anyone can compute a plain hash"
    office = HeadOffice()
    signed = b"seq=1;" + order
    guessed_tag = secrets.token_bytes(32)
    print(
        f"   with an HMAC, the forged order needs a tag; a guess is accepted: {office.accept(b'seq=1;' + forged, guessed_tag)}"
    )
    assert not office.accept(b"seq=1;" + forged, guessed_tag)
    assert not office.accept(b"seq=1;" + forged, tag(signed)), "a tag is bound to its message"

    print("\n3. Replay: the HMAC is valid, the sequence number rejects it")
    mac = tag(signed)
    print(f"   first delivery accepted: {office.accept(signed, mac)}")
    print(f"   same bytes replayed accepted: {office.accept(signed, mac)}")
    office2 = HeadOffice()
    assert office2.accept(signed, mac) and not office2.accept(signed, mac)
    assert office2.accept(b"seq=2;" + order, tag(b"seq=2;" + order)), "a new order with the next number passes"


if __name__ == "__main__":
    main()
