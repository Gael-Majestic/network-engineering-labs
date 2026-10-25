"""Lecture 8, example 1: an Active Directory domain as a tree of objects.

The domain corp.example.com is modelled with its organisational units (OUs), users, computers and
groups. We show:

1. distinguished names (DNs): every object's unique path in the tree;
2. the two logon names: CORP\\thandi (sAMAccountName) and thandi@corp.example.com (UPN);
3. LDAP-style searches with a base, a scope and a filter;
4. nested groups: the effective memberships that end up in a user's access token;
5. how a computer finds a domain controller: DNS SRV records, preferring its own site.

Run:  python lectures/08-active-directory/examples/directory.py
"""

from __future__ import annotations

from dataclasses import dataclass, field

DOMAIN = "corp.example.com"
DOMAIN_DN = ",".join(f"DC={part}" for part in DOMAIN.split("."))  # DC=corp,DC=example,DC=com
NETBIOS = "CORP"


@dataclass
class Entry:
    dn: str
    object_class: str  # organizationalUnit, user, computer, group
    attributes: dict[str, str] = field(default_factory=dict)
    member_of: list[str] = field(default_factory=list)  # DNs of groups this object is a direct member of


directory: dict[str, Entry] = {}


def add(dn: str, object_class: str, member_of: list[str] | None = None, **attributes: str) -> Entry:
    entry = Entry(dn, object_class, attributes, member_of or [])
    directory[dn] = entry
    return entry


def ou(path: str) -> str:
    """'Staff/IT' -> 'OU=IT,OU=Staff,DC=corp,DC=example,DC=com' (a DN lists the most specific part first)."""
    return ",".join(f"OU={part}" for part in reversed(path.split("/"))) + "," + DOMAIN_DN


def search(base: str, scope: str, **equals: str) -> list[str]:
    """scope: 'base' (only the base), 'one' (direct children), 'subtree' (everything below)."""
    results = []
    for dn, entry in directory.items():
        if scope == "base":
            in_scope = dn == base
        elif scope == "one":
            in_scope = dn.endswith("," + base) and dn.count(",") == base.count(",") + 1
        else:
            in_scope = dn == base or dn.endswith("," + base)
        values = {"objectClass": entry.object_class, **entry.attributes}
        if in_scope and all(values.get(k) == v for k, v in equals.items()):
            results.append(dn)
    return sorted(results)


def effective_groups(dn: str, seen: set[str] | None = None) -> set[str]:
    """All groups an object belongs to, directly or through nested groups (recursion, as Windows does at logon)."""
    seen = set() if seen is None else seen
    for group in directory[dn].member_of:
        if group not in seen:
            seen.add(group)
            effective_groups(group, seen)  # a group can itself be a member of other groups
    return seen


def cn(dn: str) -> str:
    return dn.split(",")[0].split("=")[1]


def main() -> None:
    for path in ["Staff", "Staff/IT", "Staff/Finance", "Computers", "Computers/Laptops", "Groups"]:
        add(ou(path), "organizationalUnit")
    groups = ou("Groups")
    remote = add(f"CN=Remote Desktop Users,{groups}", "group").dn
    server_admins = add(f"CN=Server Admins,{groups}", "group", member_of=[remote]).dn
    it_staff = add(f"CN=IT Staff,{groups}", "group", member_of=[server_admins]).dn
    finance = add(f"CN=Finance Team,{groups}", "group").dn
    thandi = add(
        f"CN=Thandi Nkosi,{ou('Staff/IT')}",
        "user",
        [it_staff],
        sAMAccountName="thandi",
        department="IT",
        title="Network Engineer",
    ).dn
    add(f"CN=Ben Dlamini,{ou('Staff/IT')}", "user", [it_staff], sAMAccountName="ben", department="IT", title="Helpdesk")
    add(
        f"CN=Amara Okafor,{ou('Staff/Finance')}",
        "user",
        [finance],
        sAMAccountName="amara",
        department="Finance",
        title="Accountant",
    )
    add(f"CN=LAPTOP-042,{ou('Computers/Laptops')}", "computer", sAMAccountName="LAPTOP-042$")

    print(f"The domain {DOMAIN} as a tree (the DN of each object is its path from the top):")
    for dn in sorted(directory, key=lambda d: list(reversed(d.split(",")))):
        depth = dn.count(",") - DOMAIN_DN.count(",") - 1
        print(f"  {'  ' * depth}{dn.split(',')[0]:<28} [{directory[dn].object_class}]")

    print(f"\n1. Thandi's distinguished name:\n   {thandi}")
    sam = directory[thandi].attributes["sAMAccountName"]
    print(f"2. Logon names: {NETBIOS}\\{sam}  or  {sam}@{DOMAIN}")

    print("\n3. LDAP searches (base, scope, filter):")
    it_users = search(ou("Staff"), "subtree", objectClass="user", department="IT")
    print(f"   base OU=Staff, subtree, (&(objectClass=user)(department=IT)) -> {[cn(d) for d in it_users]}")
    direct = search(ou("Staff"), "one")
    print(f"   base OU=Staff, one level, (objectClass=*)                     -> {[cn(d) for d in direct]}")
    all_users = search(DOMAIN_DN, "subtree", objectClass="user")
    print(f"   base {DOMAIN_DN}, subtree, (objectClass=user)  -> {len(all_users)} users")

    print("\n4. Nested groups: Thandi is directly in 'IT Staff' only, but her access token contains:")
    token = effective_groups(thandi)
    for group in sorted(token):
        print(f"   - {cn(group)}")

    srv = {
        f"_ldap._tcp.dc._msdcs.{DOMAIN}": [
            (0, 100, 389, "dc1.corp.example.com"),
            (0, 100, 389, "dc2.corp.example.com"),
        ],
        f"_ldap._tcp.CapeTown._sites.dc._msdcs.{DOMAIN}": [(0, 100, 389, "dc-cpt.corp.example.com")],
        f"_kerberos._tcp.dc._msdcs.{DOMAIN}": [
            (0, 100, 88, "dc1.corp.example.com"),
            (0, 100, 88, "dc2.corp.example.com"),
        ],
    }

    def locate_dc(site: str | None) -> str:
        site_record = f"_ldap._tcp.{site}._sites.dc._msdcs.{DOMAIN}"
        records = srv.get(site_record) or srv[f"_ldap._tcp.dc._msdcs.{DOMAIN}"]
        return min(records)[3]  # lowest priority first (weight would spread load between equals)

    print("\n5. Finding a domain controller with DNS SRV records:")
    for name, records in srv.items():
        print(f"   {name:<48} -> {', '.join(f'{t}:{p}' for _, _, p, t in records)}")
    print(f"   a laptop in the Cape Town site uses   {locate_dc('CapeTown')}")
    print(f"   a laptop in a site without a DC uses  {locate_dc('Durban')}")

    # The claims of the lecture, checked:
    assert thandi == "CN=Thandi Nkosi,OU=IT,OU=Staff,DC=corp,DC=example,DC=com"
    assert [cn(d) for d in it_users] == ["Ben Dlamini", "Thandi Nkosi"], "a subtree search with a filter"
    assert [cn(d) for d in direct] == ["Finance", "IT"], "a one-level search sees only direct children"
    assert {cn(g) for g in token} == {"IT Staff", "Server Admins", "Remote Desktop Users"}, "nested groups resolved"
    assert locate_dc("CapeTown") == "dc-cpt.corp.example.com" and locate_dc("Durban") == "dc1.corp.example.com"


if __name__ == "__main__":
    main()
