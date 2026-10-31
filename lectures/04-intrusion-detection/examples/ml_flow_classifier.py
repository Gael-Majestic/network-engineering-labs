"""Lecture 4, example 4: a machine-learning IDS on flows, tested on its own day and on another day.

The pipeline of a flow-based ML detector, end to end:

    packets -> flow meter -> 17 features -> public log scaling -> random forest -> class

Two capture days are generated. On day 2 the attack tools are configured differently, as happens
between real capture days and between a laboratory and a real network:

* the SYN flood tool retransmits each SYN after 1 s and 3 s, as a real TCP stack would;
* the UDP flood uses 512-byte instead of 1,024-byte datagrams;
* the DNS answers are 4,000 bytes, so they arrive as three fragments instead of two.

The forest is scored twice: on a random 30% of day 1 that it did not train on (the usual "test
split"), and on day 2.

Scaling uses fixed caps from protocol limits (the 65,535-byte IP packet, the 120 s flow timeout),
never statistics of the data, as in the CIC-DDoS2019 study this course supports.

Run:  python lectures/04-intrusion-detection/examples/ml_flow_classifier.py
"""

from __future__ import annotations

import random

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, recall_score
from sklearn.model_selection import train_test_split

from netsec.flows import FEATURES, extract_flows, features
from netsec.packets import TCP, Packet, dns_lookup, dns_reflection, tcp_session, udp_flood

CLASSES = ["benign", "syn", "udp", "dns"]
CAPS = {
    "Protocol": 17,
    "Flow Duration": 120e6,
    "Flow IAT Mean": 120e6,
    "Flow IAT Std": 120e6,
    "Total Fwd Packets": 1e5,
    "Total Backward Packets": 1e5,
    "Total Length of Fwd Packets": 1e8,
    "Total Length of Bwd Packets": 1e8,
    "Fwd Packet Length Max": 65535,
    "Fwd Packet Length Mean": 65535,
    "Fwd Packet Length Std": 65535,
    "Bwd Packet Length Max": 65535,
    "Bwd Packet Length Mean": 65535,
    "Flow Bytes/s": 1e10,
    "Flow Packets/s": 1e7,
    "Init_Win_bytes_forward": 65535,
    "Init_Win_bytes_backward": 65535,
}
N = 300  # flows per class and day


def benign(rng: random.Random) -> list[Packet]:
    packets: list[Packet] = []
    for i in range(N):
        client, t = f"10.0.{i // 250}.{i % 250 + 1}", rng.uniform(0, 3600)
        if rng.random() < 0.7:
            packets += tcp_session(
                rng, client, "192.0.2.80", 443, t, rng.randint(80, 900), int(rng.lognormvariate(9, 1.5))
            )
        else:
            packets += dns_lookup(rng, client, "10.0.0.53", t)
    return packets


def syn(rng: random.Random, retransmit: bool) -> list[Packet]:
    packets = []
    for _ in range(N):
        src, sport, t = f"203.0.113.{rng.randint(1, 254)}", rng.randint(1024, 65535), rng.uniform(0, 600)
        for delay in (0.0, 1.0, 3.0) if retransmit else (0.0,):
            packets.append(Packet(t + delay, src, "192.0.2.80", sport, 80, TCP, 0, "S", 29200))
    return packets


def udp(rng: random.Random, size: int) -> list[Packet]:
    return [
        p
        for _ in range(N)
        for p in udp_flood(rng, "198.51.100.4", "192.0.2.80", rng.uniform(0, 600), 1, rng.randint(20, 200), size)
    ]


def dns(rng: random.Random, answer: int) -> list[Packet]:
    reflectors = [f"203.0.{r // 250}.{r % 250 + 1}" for r in range(N)]
    return dns_reflection(rng, reflectors, "192.0.2.80", 0.0, answers=20 * N, answer_bytes=answer)


def capture_day(rng: random.Random, day: int) -> tuple[np.ndarray, np.ndarray]:
    traffic = {
        "benign": benign(rng),
        "syn": syn(rng, retransmit=day == 2),
        "udp": udp(rng, size=1024 if day == 1 else 512),
        "dns": dns(rng, answer=2944 if day == 1 else 4000),
    }
    rows, labels = [], []
    for label, packets in traffic.items():
        for flow in extract_flows(packets, rule="connection"):
            rows.append(list(features(flow).values()))  # in the order of FEATURES
            labels.append(label)
    return scale(np.array(rows, dtype=float)), np.array(labels)


def scale(X: np.ndarray) -> np.ndarray:
    caps = np.array([CAPS[name] for name in FEATURES])
    X = np.nan_to_num(X, posinf=1e15)
    return np.log1p(np.clip(X, 0, caps)) / np.log1p(caps)


def score(name: str, model: RandomForestClassifier, X: np.ndarray, y: np.ndarray) -> tuple[float, dict[str, float]]:
    pred = model.predict(X)
    macro = float(f1_score(y, pred, labels=CLASSES, average="macro"))
    recall = dict(zip(CLASSES, recall_score(y, pred, labels=CLASSES, average=None), strict=True))
    print(f"   {name:<26} macro-F1 {macro:.3f}   recall " + "  ".join(f"{c} {r:.2f}" for c, r in recall.items()))
    return macro, recall


def main() -> None:
    rng = random.Random(11)
    X1, y1 = capture_day(rng, 1)
    X2, y2 = capture_day(rng, 2)
    print(f"Day 1: {len(y1)} flows; day 2: {len(y2)} flows; {len(FEATURES)} features each\n")

    Xtr, Xte, ytr, yte = train_test_split(X1, y1, test_size=0.3, stratify=y1, random_state=0)
    model = RandomForestClassifier(n_estimators=200, random_state=0).fit(Xtr, ytr)
    print("Random forest trained on 70% of day 1")
    same_day, _ = score("tested on the rest of day 1", model, Xte, yte)
    other_day, recall2 = score("tested on day 2", model, X2, y2)

    importances = sorted(zip(model.feature_importances_, FEATURES, strict=True), reverse=True)[:4]
    print("\nFeatures the forest relies on most: " + ", ".join(f"{name} ({w:.2f})" for w, name in importances))
    pred2 = model.predict(X2[y2 == "syn"])
    labels, counts = np.unique(pred2, return_counts=True)
    print(
        "Day-2 SYN-flood flows were classified as: "
        + ", ".join(f"{lab} {c}" for lab, c in zip(labels, counts, strict=True))
    )

    assert same_day > 0.99, "a random split of one day is almost perfectly separable"
    assert other_day < same_day - 0.1, "the same model on another day loses much of that"
    assert min(recall2.values()) < 0.5, "at least one attack class is mostly missed on day 2"


if __name__ == "__main__":
    main()
