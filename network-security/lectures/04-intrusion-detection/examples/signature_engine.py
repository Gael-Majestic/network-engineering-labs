"""Lecture 4, example 1: a small signature engine in the style of Snort and Suricata.

A rule has a header (action, protocol, source, direction, destination) and options in parentheses.
This engine understands a subset of Suricata's options:

    msg:"...";           text of the alert
    flags:S;             exactly these TCP flags (S = SYN only)
    content:"...";       bytes that must appear in the payload
    http.uri;            the following content is matched against the normalised request URI
                         (percent-decoded, "../" resolved), as Suricata's sticky buffer does
    threshold: type threshold, track by_dst, count N, seconds T;
                         alert once per N matches within T seconds for the same destination
    sid:N;               rule identifier

The traffic: ordinary web requests, a path-traversal attack in plain and in encoded form, a harmless
request that happens to contain the signature, and a SYN flood.

Run:  python lectures/04-intrusion-detection/examples/signature_engine.py
"""

from __future__ import annotations

import posixpath
import random
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

from netsec.packets import TCP, Packet, syn_flood, tcp_session

RULES = r"""
alert tcp any any -> any 80 (msg:"Path traversal: /etc/passwd in payload"; content:"/etc/passwd"; sid:1000001;)
alert tcp any any -> any 80 (msg:"Path traversal: /etc/passwd in normalised URI"; http.uri; content:"/etc/passwd"; sid:1000002;)
alert tcp any any -> any any (msg:"Possible SYN flood"; flags:S; threshold: type threshold, track by_dst, count 200, seconds 1; sid:1000003;)
"""


@dataclass
class Rule:
    sid: int
    msg: str
    proto: str
    dport: int | None
    flags: str | None = None
    content: bytes | None = None
    in_uri: bool = False
    threshold: tuple[int, float] | None = None  # (count, seconds), tracked by destination
    hits: dict[str, list[float]] = field(default_factory=dict)


def parse(text: str) -> list[Rule]:
    rules = []
    for line in filter(None, map(str.strip, text.splitlines())):
        parts = re.fullmatch(r"(.*?)\((.*)\)", line)
        assert parts, f"not a rule: {line}"
        header, body = parts.groups()
        _, proto, _, _, _, _, dport = header.split()
        opts = re.findall(r'([\w.]+)(?::\s*("[^"]*"|[^;]*))?;', body)
        rule = Rule(0, "", proto, None if dport == "any" else int(dport))
        for key, value in opts:
            value = value.strip('"')
            if key == "sid":
                rule.sid = int(value)
            elif key == "msg":
                rule.msg = value
            elif key == "flags":
                rule.flags = value
            elif key == "http.uri":
                rule.in_uri = True
            elif key == "content":
                rule.content = value.encode()
            elif key == "threshold":
                params = dict(part.strip().split(" ", 1) for part in value.split(","))
                rule.threshold = int(params["count"]), float(params["seconds"])
        rules.append(rule)
    return rules


def normalised_uri(payload: bytes) -> bytes:
    """The path of an HTTP request line, decoded and with dot segments removed."""
    request_line = payload.split(b"\r\n", 1)[0].split(b" ")
    if len(request_line) < 3 or not request_line[2].startswith(b"HTTP/"):
        return b""
    return posixpath.normpath(unquote(request_line[1].decode("latin-1"))).encode("latin-1")


def matches(rule: Rule, p: Packet) -> bool:
    if rule.proto == "tcp" and p.proto != TCP:
        return False
    if rule.dport is not None and p.dport != rule.dport:
        return False
    if rule.flags is not None and p.flags != rule.flags:
        return False
    if rule.content is not None:
        buffer = normalised_uri(p.data) if rule.in_uri else p.data
        if rule.content not in buffer:
            return False
    return True


def inspect(rules: list[Rule], packets: list[Packet]) -> list[tuple[int, str, str]]:
    alerts = []
    for p in sorted(packets, key=lambda q: q.ts):
        for rule in rules:
            if not matches(rule, p):
                continue
            if rule.threshold is not None:
                count, seconds = rule.threshold
                recent = [t for t in rule.hits.get(p.dst, []) if p.ts - t < seconds] + [p.ts]
                if len(recent) < count:
                    rule.hits[p.dst] = recent
                    continue
                rule.hits[p.dst] = []
            alerts.append((rule.sid, rule.msg, p.src))
    return alerts


def request(path: str) -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: shop.example\r\n\r\n".encode()


def main() -> None:
    rng = random.Random(8)
    rules = parse(RULES)
    traffic: list[Packet] = []
    for i in range(300):  # five minutes of ordinary browsing, including normal connection set-ups
        path = rng.choice(["/", "/products", "/cart", "/static/app.js", "/search?q=shoes"])
        traffic += tcp_session(rng, f"10.0.1.{i % 50 + 1}", "192.0.2.80", 80, i, 120, 3000, data=request(path))
    attacks = {
        "plain": ("10.0.9.9", "/download?file=../../../etc/passwd"),
        "encoded": ("10.0.9.10", "/static/..%2f..%2f..%2fetc%2fpasswd"),
        "harmless": ("10.0.1.77", "/blog/why-etc-files-like-/etc/passwd-matter"),
    }
    for src, path in attacks.values():
        traffic += tcp_session(rng, src, "192.0.2.80", 80, 100.5, 120, 400, data=request(path))
    traffic += syn_flood(rng, "192.0.2.80", 80, start=200.0, count=3000, rate=1500)

    alerts = inspect(rules, traffic)
    by_rule: dict[int, list[str]] = {}
    for sid, _msg, src in alerts:
        by_rule.setdefault(sid, []).append(src)
    print(f"{len(traffic):,} packets inspected against {len(rules)} rules\n")
    for rule in rules:
        sources = by_rule.get(rule.sid, [])
        print(f"sid {rule.sid}  {rule.msg}")
        print(
            f"         {len(sources)} alerts, sources {sorted(set(sources)) if len(set(sources)) < 4 else 'spoofed, many'}"
        )
    print()
    print(f"encoded attack   {attacks['encoded'][1]!r}")
    print(f"normalised URI   {normalised_uri(request(attacks['encoded'][1])).decode()!r}")

    raw, uri, flood = (set(by_rule.get(sid, [])) for sid in (1000001, 1000002, 1000003))
    assert raw == {"10.0.9.9", "10.0.1.77"}, "the raw content rule misses the encoded attack and flags a harmless page"
    assert uri == {"10.0.9.9", "10.0.9.10", "10.0.1.77"}, "normalising the URI catches the encoded attack"
    assert len(by_rule[1000003]) == 3000 // 200, "one alert per 200 SYNs within a second"
    assert all(src.startswith("203.0.113.") for src in flood), "ordinary handshakes never reach the threshold"


if __name__ == "__main__":
    main()
