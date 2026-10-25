"""Lecture 8, example 2: Kerberos, the ticket system behind every Active Directory logon.

Three parties: Thandi's laptop (client), the domain controller's Key Distribution Center (KDC), and
a file server. The KDC shares a secret key with every account: Thandi's key is derived from her
password, the file server has its own key, and the KDC's own account (krbtgt) has another.

    1. AS exchange:  "I am Thandi" (proved by encrypting a timestamp with her key) -> a TGT
    2. TGS exchange: TGT + "I want the file server"                                -> a service ticket
    3. AP exchange:  service ticket -> the file server, which checks it WITHOUT asking the KDC

Then four attacks or mistakes are rejected: a wrong password, a tampered ticket, a 10-minute clock
difference, and an expired ticket. Finally we check that the password never crossed the network.

Cryptography note: real Kerberos uses AES. To stay dependency-free this example uses a TOY cipher
(SHA-256 keystream + HMAC); it shows who can read and check what, and is NOT secure.

Run:  python lectures/08-active-directory/examples/kerberos.py
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os

MAX_SKEW = 5 * 60  # seconds; Windows' default
TGT_LIFETIME = 10 * 3600


def key_from_password(account: str, password: str) -> bytes:
    return hashlib.sha256(f"{account}:{password}".encode()).digest()  # real AD: an AES key derived from the password


def xor_stream(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """XOR data with a keystream made by hashing key + nonce + counter (the same call encrypts and decrypts)."""
    blocks = (hashlib.sha256(key + nonce + i.to_bytes(4, "big")).digest() for i in range(len(data) // 32 + 1))
    stream = b"".join(blocks)[: len(data)]
    return bytes(d ^ k for d, k in zip(data, stream, strict=True))


def seal(key: bytes, data: dict) -> bytes:
    """Toy authenticated encryption: only someone with `key` can read or check it."""
    plain = json.dumps(data).encode()
    nonce = os.urandom(16)
    cipher = xor_stream(key, nonce, plain)
    tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
    return nonce + tag + cipher


def unseal(key: bytes, blob: bytes) -> dict:
    nonce, tag, cipher = blob[:16], blob[16:48], blob[48:]
    if not hmac.compare_digest(tag, hmac.new(key, nonce + cipher, hashlib.sha256).digest()):
        raise PermissionError("integrity check failed: wrong key or tampered data")
    return json.loads(xor_stream(key, nonce, cipher))


wire: list[bytes] = []  # everything that crosses the network


def send(message: dict) -> dict:
    wire.append(json.dumps({k: v.hex() if isinstance(v, bytes) else v for k, v in message.items()}).encode())
    return message


class KDC:
    def __init__(self) -> None:
        self.keys = {
            "thandi": key_from_password("thandi", "Correct-Horse-7"),  # stored by the DC, never the password itself
            "cifs/fileserver": os.urandom(32),  # the file server's account key
            "krbtgt": os.urandom(32),  # the KDC's own key: signs every TGT
        }
        self.groups = {"thandi": ["IT Staff", "Server Admins"]}

    def as_exchange(self, request: dict, now: int) -> dict:
        user = request["user"]
        stamp = unseal(self.keys[user], request["preauth"])  # fails if the client does not know the password
        if abs(stamp["time"] - now) > MAX_SKEW:
            raise PermissionError("clock skew too great")
        session = os.urandom(32).hex()
        tgt = seal(self.keys["krbtgt"], {"user": user, "session": session, "expires": now + TGT_LIFETIME})
        return send({"tgt": tgt, "for_client": seal(self.keys[user], {"session": session})})

    def tgs_exchange(self, request: dict, now: int) -> dict:
        tgt = unseal(self.keys["krbtgt"], request["tgt"])  # only the KDC can read its own TGT
        if now > tgt["expires"]:
            raise PermissionError("TGT expired: log on again")
        auth = unseal(bytes.fromhex(tgt["session"]), request["authenticator"])
        if auth["user"] != tgt["user"] or abs(auth["time"] - now) > MAX_SKEW:
            raise PermissionError("bad authenticator")
        service_session = os.urandom(32).hex()
        ticket = seal(self.keys[request["service"]], {"user": tgt["user"], "groups": self.groups[tgt["user"]],
                                                       "session": service_session, "expires": tgt["expires"]})  # fmt: skip
        return send({"ticket": ticket, "for_client": seal(bytes.fromhex(tgt["session"]), {"session": service_session})})


class FileServer:
    def __init__(self, key: bytes) -> None:
        self.key = key  # it knows only ITS OWN key, not the KDC's and not Thandi's

    def ap_exchange(self, request: dict, now: int) -> str:
        ticket = unseal(self.key, request["ticket"])
        auth = unseal(bytes.fromhex(ticket["session"]), request["authenticator"])
        if abs(auth["time"] - now) > MAX_SKEW:
            raise PermissionError("clock skew too great")
        if now > ticket["expires"]:
            raise PermissionError("ticket expired")
        return f"welcome {ticket['user']}, groups {ticket['groups']}"


def log_on(kdc: KDC, server: FileServer, password: str, now: int, client_clock: int | None = None) -> str:
    clock = now if client_clock is None else client_clock
    user_key = key_from_password("thandi", password)  # computed on the laptop; the password stays there
    as_reply = kdc.as_exchange(send({"user": "thandi", "preauth": seal(user_key, {"time": clock})}), now)
    session = bytes.fromhex(unseal(user_key, as_reply["for_client"])["session"])
    tgs_reply = kdc.tgs_exchange(send({"tgt": as_reply["tgt"], "service": "cifs/fileserver",
                                       "authenticator": seal(session, {"user": "thandi", "time": clock})}), now)  # fmt: skip
    service_session = bytes.fromhex(unseal(session, tgs_reply["for_client"])["session"])
    return server.ap_exchange(send({"ticket": tgs_reply["ticket"],
                                    "authenticator": seal(service_session, {"user": "thandi", "time": clock})}), now)  # fmt: skip


def attempt(label: str, action) -> str:
    try:
        result = action()
    except (PermissionError, KeyError, ValueError) as error:
        result = f"REJECTED: {error}"
    print(f"  {label:<44} {result}")
    return result


def main() -> None:
    kdc = KDC()
    server = FileServer(kdc.keys["cifs/fileserver"])
    now = 1_800_000_000

    print("Logging on and opening the file server:")
    ok = attempt("correct password", lambda: log_on(kdc, server, "Correct-Horse-7", now))
    wrong = attempt("wrong password", lambda: log_on(kdc, server, "guess123", now))
    skew = attempt("laptop clock 10 minutes fast", lambda: log_on(kdc, server, "Correct-Horse-7", now, now + 600))

    print("\nAttacks on the tickets themselves:")
    as_reply = kdc.as_exchange(
        {"user": "thandi", "preauth": seal(key_from_password("thandi", "Correct-Horse-7"), {"time": now})}, now
    )
    forged = bytearray(as_reply["tgt"])
    forged[-5] ^= 0x01  # flip one bit, e.g. trying to change the user name or expiry inside the TGT
    tampered = attempt(
        "tampered TGT",
        lambda: kdc.tgs_exchange({"tgt": bytes(forged), "service": "cifs/fileserver", "authenticator": b""}, now),
    )
    expired = attempt(
        "TGT used 11 hours later",
        lambda: kdc.tgs_exchange(
            {"tgt": as_reply["tgt"], "service": "cifs/fileserver", "authenticator": b""}, now + 11 * 3600
        ),
    )

    leaked = any(b"Correct-Horse-7" in message for message in wire)
    print(
        f"\n{len(wire)} messages crossed the network; the password appears in {'some' if leaked else 'none'} of them."
    )
    print("The file server never contacted the KDC: the ticket, sealed with its own key, was enough.")

    # The claims of the lecture, checked:
    assert ok == "welcome thandi, groups ['IT Staff', 'Server Admins']"
    assert "integrity check failed" in wrong, "pre-authentication fails without the right password"
    assert "clock skew" in skew and "integrity check failed" in tampered and "expired" in expired
    assert not leaked, "Kerberos never sends the password"


if __name__ == "__main__":
    main()
