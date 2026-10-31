"""Lecture 4, example 5: the base-rate fallacy (Axelsson, 2000).

A detector that finds 99% of attacks and raises a false alarm on only 0.1% of benign flows sounds
excellent. Whether its alarms are worth reading depends on how rare attacks are. By Bayes' rule,

    P(attack | alarm) = TPR * P(attack) / (TPR * P(attack) + FPR * P(benign))

1. The same detector on a balanced laboratory test set and on a day of real traffic.
2. The false-alarm rate needed before half of the alarms are real.
3. Why accuracy says nothing on such data, and macro-F1 and per-class recall say more.

Run:  python lectures/04-intrusion-detection/examples/base_rate_fallacy.py
"""

from __future__ import annotations

TPR, FPR = 0.99, 0.001


def alarms(benign: int, attacks: int, tpr: float = TPR, fpr: float = FPR) -> tuple[float, float, float]:
    """Expected true alarms, false alarms and precision."""
    tp, fp = tpr * attacks, fpr * benign
    return tp, fp, tp / (tp + fp)


def main() -> None:
    print(f"Detector: detection rate (TPR) {TPR:.0%}, false-alarm rate (FPR) {FPR:.1%}\n")

    print("1. Same detector, two test sets")
    lab = alarms(benign=10_000, attacks=10_000)
    real = alarms(benign=10_000_000 - 100, attacks=100)
    print(
        f"   balanced lab set, 10,000 + 10,000 flows: {lab[0]:>6,.0f} true, {lab[1]:>6,.0f} false alarms, precision {lab[2]:.1%}"
    )
    print(
        f"   one day, 10 million flows, 100 attacks:  {real[0]:>6,.0f} true, {real[1]:>6,.0f} false alarms, precision {real[2]:.1%}"
    )
    assert lab[2] > 0.99 and real[2] < 0.01, "the base rate, not the detector, changed"

    print("\n2. What false-alarm rate makes half the alarms real on that day?")
    needed = TPR * 100 / (10_000_000 - 100)
    print(f"   FPR = {needed:.1e}, i.e. about one false alarm per {1 / needed:,.0f} benign flows")
    assert abs(alarms(10_000_000 - 100, 100, fpr=needed)[2] - 0.5) < 1e-9

    print("\n3. Accuracy hides everything on rare attacks")
    benign, attacks = 10_000_000 - 100, 100
    accuracy_silent = benign / (benign + attacks)
    print(f"   a 'detector' that never raises an alarm is {accuracy_silent:.3%} accurate")
    print("   its recall on the attack class is 0, so its macro-F1 over the two classes is at most 0.5")
    assert accuracy_silent > 0.9999

    print("\nLesson: scores on balanced laboratory sets show whether classes *can* be told apart;")
    print("how many alarms an analyst must read depends on the base rate of the network it runs on.")


if __name__ == "__main__":
    main()
