"""Lecture 9, example 2: "I changed the GPO, why has the laptop not got it yet?"

An administrator edits the "Staff Baseline" GPO at 10:00 on the Johannesburg domain controller. Two
things decide when a laptop actually applies the change:

1. replication: the change must first reach the laptop's own DC. Inside a site this takes seconds;
   between sites it follows the site link's schedule (every 180 minutes by default);
2. the background refresh: a laptop re-reads policy every 90 minutes plus a random 0-30 minute offset
   (so a thousand laptops do not all hit the DC at once). It compares the GPO's version number with
   the one it applied last time and only re-applies GPOs that changed.

`gpupdate /force` triggers a refresh immediately, but it cannot fetch a version its DC does not have.

Run:  python lectures/09-group-policy/examples/refresh.py
"""

from __future__ import annotations

import random

INTERVAL, MAX_OFFSET = 90, 30  # minutes: Windows' default background refresh for member computers
INTERSITE_EVERY = 180  # minutes: the default replication interval of a site link
CHANGE_AT = 10 * 60  # the administrator edits the GPO at 10:00 on DC-JHB


def clock(minute: int) -> str:
    return f"{minute // 60:02d}:{minute % 60:02d}"


def dc_version(dc: str, minute: int) -> int:
    """The GPO version each DC holds at a given time (4 before the edit, 5 after it reaches that DC)."""
    if dc == "DC-JHB":
        return 5 if minute >= CHANGE_AT else 4
    next_replication = -(-CHANGE_AT // INTERSITE_EVERY) * INTERSITE_EVERY  # the next 180-minute boundary
    return 5 if minute >= next_replication else 4


def run_laptop(name: str, dc: str, rng: random.Random, forced: list[int]) -> tuple[list[tuple[int, str]], int]:
    """Simulate a laptop from 08:00 to 18:00; return its log and the minute it applied version 5."""
    log, applied, got_change = [], 0, -1
    refreshes = [8 * 60]  # startup: computer policy, then user policy at logon
    while refreshes[-1] < 18 * 60:
        refreshes.append(refreshes[-1] + INTERVAL + rng.randint(0, MAX_OFFSET))
    for minute in sorted(refreshes[:-1] + forced):
        kind = "gpupdate /force" if minute in forced else ("startup" if minute == 8 * 60 else "background refresh")
        on_dc = dc_version(dc, minute)
        if on_dc > applied:
            applied = on_dc
            action = f"version {on_dc} is new: apply it"
            if on_dc == 5 and got_change < 0:
                got_change = minute
        elif minute in forced:
            action = f"version {on_dc} unchanged: re-apply it anyway (that is what /force does)"
        else:
            action = f"version {on_dc} unchanged: skip"
        log.append((minute, f"{name:<11} {kind:<19} asks {dc:<7} -> {action}"))
    return log, got_change


def main() -> None:
    rng = random.Random(9)
    jhb_log, jhb_got = run_laptop("laptop-jhb", "DC-JHB", rng, forced=[])
    cpt_log, cpt_got = run_laptop("laptop-cpt", "DC-CPT", rng, forced=[CHANGE_AT + 30])

    events = jhb_log + cpt_log + [(CHANGE_AT, "admin       edits 'Staff Baseline' on DC-JHB: version 4 -> 5")]
    replicated = next(m for m in range(CHANGE_AT, 24 * 60) if dc_version("DC-CPT", m) == 5)
    events.append((replicated, "DC-JHB      replicates the change to DC-CPT (site link schedule)"))
    for minute, text in sorted(events):
        print(f"{clock(minute)}  {text}")

    print(f"\nlaptop-jhb applied the change at {clock(jhb_got)}, {jhb_got - CHANGE_AT} minutes after the edit")
    print(f"laptop-cpt applied the change at {clock(cpt_got)}, {cpt_got - CHANGE_AT} minutes after the edit")
    print("gpupdate /force at 10:30 in Cape Town did not help: DC-CPT did not have version 5 yet.")

    # The claims of the lecture, checked:
    assert 0 < jhb_got - CHANGE_AT <= INTERVAL + MAX_OFFSET, "same site: at most one refresh interval"
    assert replicated == 12 * 60 and cpt_got >= replicated, "another site: only after replication"
    assert dc_version("DC-CPT", CHANGE_AT + 30) == 4, "gpupdate /force cannot fetch what the DC does not have"
    assert any("gpupdate /force" in text and "version 4" in text for _, text in cpt_log)


if __name__ == "__main__":
    main()
