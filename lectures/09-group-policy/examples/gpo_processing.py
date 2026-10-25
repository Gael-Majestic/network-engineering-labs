"""Lecture 9, example 1: which Group Policy settings win, and why.

Windows applies the GPOs linked to the site, then the domain, then each OU from the top down (LSDOU).
A later GPO overwrites an earlier one, so the closest container usually wins. Four rules change that:

1. link order: inside one container, link order 1 is applied last and wins;
2. block inheritance on an OU drops the GPOs linked above it...
3. ...except those whose link is ENFORCED, which also beat every GPO below them;
4. security filtering: a GPO applies only to members of the groups it is filtered to.

The result for one user is the Resultant Set of Policy (RSoP), which `gpresult /r` shows on Windows.
This example computes it for three users and checks each rule.

Run:  python lectures/09-group-policy/examples/gpo_processing.py
"""

from __future__ import annotations

from dataclasses import dataclass, field

DOMAIN = "corp.example.com"


@dataclass
class GPO:
    name: str
    settings: dict[str, str]  # user configuration settings, e.g. {"Screen lock (minutes)": "15"}
    applies_to: set[str] = field(default_factory=lambda: {"Authenticated Users"})  # security filtering


@dataclass
class Link:
    gpo: GPO
    enforced: bool = False


@dataclass
class User:
    name: str
    site: str
    ous: list[str]  # from the top down, e.g. ["OU=Staff", "OU=IT,OU=Staff"]
    groups: set[str]


def processing_order(
    links: dict[str, list[Link]], blocked: set[str], user: User
) -> tuple[list[tuple[Link, str]], list[tuple[Link, str]]]:
    """Return (GPOs in the order they are applied, GPOs dropped by block inheritance)."""
    hierarchy = [f"Site: {user.site}", DOMAIN, *user.ous]
    block_level = max((i for i, c in enumerate(hierarchy) if c in blocked), default=0)
    normal, enforced, dropped = [], [], []
    for level, container in enumerate(hierarchy):
        for link in reversed(links.get(container, [])):  # link order 1 is applied last, so it wins
            if link.enforced:
                continue
            (normal if level >= block_level else dropped).append((link, container))
    for container in reversed(hierarchy):  # enforced: the HIGHEST container is applied last, so it wins
        for link in reversed(links.get(container, [])):
            if link.enforced:
                enforced.append((link, container))
    return normal + enforced, dropped


def rsop(links: dict[str, list[Link]], blocked: set[str], user: User) -> dict[str, tuple[str, str]]:
    """Print a gpresult-style report and return {setting: (value, winning GPO)}."""
    order, dropped = processing_order(links, blocked, user)
    groups = user.groups | {"Authenticated Users"}
    result: dict[str, tuple[str, str]] = {}
    print(f"RSoP for {user.name}  (site {user.site}, {user.ous[-1]})")
    for link, container in order:
        tag = " [enforced]" if link.enforced else ""
        if not link.gpo.applies_to & groups:
            print(
                f"  denied    {link.gpo.name:<22} from {container:<20} security filtering: {sorted(link.gpo.applies_to)}"
            )
            continue
        print(f"  applied   {link.gpo.name:<22} from {container}{tag}")
        for setting, value in link.gpo.settings.items():
            result[setting] = (value, link.gpo.name)  # a later GPO overwrites an earlier one
    for link, container in dropped:
        print(f"  blocked   {link.gpo.name:<22} from {container:<20} block inheritance")
    print(f"  {'setting':<24} {'value':<22} winning GPO")
    for setting, (value, gpo) in sorted(result.items()):
        print(f"  {setting:<24} {value:<22} {gpo}")
    print()
    return result


def main() -> None:
    proxy = GPO("JHB Proxy", {"Proxy server": "proxy-jhb:8080"})
    default = GPO("Default Domain Policy", {"Screen lock (minutes)": "15", "Wallpaper": "corp.jpg"})
    security = GPO("Security Baseline", {"USB storage": "blocked", "PowerShell scripts": "signed only"})
    staff = GPO("Staff Baseline", {"Screen lock (minutes)": "10", "Wallpaper": "staff.jpg", "Drive H:": r"\\fs1\home"})
    finance = GPO("Finance Drive", {"Drive F:": r"\\fs1\finance"}, applies_to={"Finance Team"})
    it_tools = GPO("IT Tools", {"Screen lock (minutes)": "30", "PowerShell scripts": "all"})
    it_legacy = GPO("IT Legacy", {"Screen lock (minutes)": "5", "USB storage": "allowed"})
    labs = GPO("Student Labs", {"Screen lock (minutes)": "5", "Wallpaper": "lab-rules.jpg"})

    links = {  # container -> links in link order (the first one is link order 1)
        "Site: Johannesburg": [Link(proxy)],
        DOMAIN: [Link(security, enforced=True), Link(default)],
        "OU=Staff": [Link(staff), Link(finance)],
        "OU=IT,OU=Staff": [Link(it_tools), Link(it_legacy)],
        "OU=Labs": [Link(labs)],
    }
    blocked = {"OU=Labs"}  # the lab OU blocks inheritance

    thandi = rsop(links, blocked, User(r"CORP\thandi", "Johannesburg", ["OU=Staff", "OU=IT,OU=Staff"], {"IT Staff"}))
    amara = rsop(links, blocked, User(r"CORP\amara", "CapeTown", ["OU=Staff", "OU=Finance,OU=Staff"], {"Finance Team"}))
    student = rsop(links, blocked, User(r"CORP\student01", "Johannesburg", ["OU=Labs"], {"Students"}))

    # The claims of the lecture, checked:
    assert thandi["Screen lock (minutes)"] == ("30", "IT Tools"), "the closest OU wins; link order 1 beats link order 2"
    assert thandi["Wallpaper"] == ("staff.jpg", "Staff Baseline"), (
        "a parent OU's setting is inherited when nothing overrides it"
    )
    assert thandi["USB storage"] == ("blocked", "Security Baseline"), "an enforced domain GPO beats the OU"
    assert thandi["PowerShell scripts"] == ("signed only", "Security Baseline")
    assert "Drive F:" not in thandi and amara["Drive F:"][1] == "Finance Drive", "security filtering"
    assert "Proxy server" not in amara, "site GPOs depend on where the computer is, not on the OU"
    assert student["Wallpaper"] == ("lab-rules.jpg", "Student Labs") and "Drive H:" not in student
    assert "Proxy server" not in student, "block inheritance drops site and domain GPOs too"
    assert student["USB storage"] == ("blocked", "Security Baseline"), "enforced links pass through block inheritance"


if __name__ == "__main__":
    main()
