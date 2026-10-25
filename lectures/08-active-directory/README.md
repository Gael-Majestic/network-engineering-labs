# Lecture 8 · Active Directory

## Learning goals

By the end of this lecture you can:

1. explain what a **directory service** is and why almost every organisation runs one;
2. describe the logical structure of **Active Directory** (AD): forests, domains, **organisational
   units**, objects, and their **distinguished names**;
3. use **groups** correctly, including nested groups, and explain why permissions go to groups and
   not to users;
4. explain how a computer **finds a domain controller** through DNS SRV records and sites;
5. walk through a **Kerberos** logon (AS, TGS and AP exchanges) and say why the password never
   crosses the network and why clocks must agree.

## 1. Why a directory?

Without a directory, every server keeps its own list of users and passwords: twenty servers, twenty
accounts per person, and a leaver who keeps access to half of them. A **directory service** keeps one
database of identities (users, computers, groups) and one place to authenticate them. Servers trust
the directory instead of keeping their own lists.

**Active Directory Domain Services** (AD DS) is Microsoft's directory, used by most organisations
that run Windows. It combines four things you already know from earlier lectures:

| Piece | What it does in AD | Port |
|---|---|---|
| **LDAP** | reads and searches the directory database | 389 (636 with TLS), 3268 global catalog |
| **Kerberos** | authenticates users and computers with tickets | 88 |
| **DNS** (lecture 5) | lets clients find domain controllers | 53 |
| **SMB** | serves Group Policy files from the SYSVOL share (lecture 9) | 445 |

The servers that hold the directory are **domain controllers** (DCs). Every DC holds a writable copy
and **replicates** changes to the others, so losing one DC loses nothing. Open-source equivalents
exist (Samba as an AD DC, FreeIPA, OpenLDAP); cloud identity (Microsoft Entra ID) is a related but
different service that speaks web protocols (OAuth 2.0, SAML) rather than LDAP and Kerberos.

## 2. The logical structure

```mermaid
flowchart TD
    F[Forest: corp.example.com] --> D1[Domain: corp.example.com<br>DC=corp,DC=example,DC=com]
    F --> D2[Child domain: za.corp.example.com]
    D1 --> OU1[OU=Staff]
    D1 --> OU2[OU=Computers]
    D1 --> OU3[OU=Groups]
    OU1 --> OU4[OU=IT]
    OU1 --> OU5[OU=Finance]
    OU4 --> U1[CN=Thandi Nkosi<br>user]
    OU2 --> OU6[OU=Laptops]
    OU6 --> C1[CN=LAPTOP-042<br>computer]
```

- A **forest** is the security boundary: one schema, one global catalog, one set of enterprise
  administrators. A **domain** is a unit of replication and administration inside it, named like a
  DNS domain.
- **Organisational units** (OUs) are folders inside a domain. They exist for two reasons: to
  **delegate** administration ("the helpdesk can reset passwords in OU=Staff") and to **link Group
  Policy** (lecture 9). OUs are not security groups: you cannot grant file access to an OU.
- Every object has a **distinguished name** (DN), its full path from the object up to the domain:

  ```text
  CN=Thandi Nkosi,OU=IT,OU=Staff,DC=corp,DC=example,DC=com
  ```

  `CN` is a common name, `OU` an organisational unit, `DC` a domain component. Read it right to
  left to walk down the tree.
- Users log on with either name: `CORP\thandi` (the old NetBIOS form with the `sAMAccountName`) or
  `thandi@corp.example.com` (the **user principal name**, UPN).
- Computers are accounts too (`LAPTOP-042$`), with their own password that the machine changes
  automatically every 30 days. That is why a machine "loses its trust relationship" after being
  restored from an old snapshot.

### LDAP searches

An LDAP search has a **base** (where to start), a **scope** (`base`, `one` level, or `subtree`) and a
**filter** written in prefix notation:

```text
(&(objectClass=user)(department=IT))           users in IT
(|(title=Helpdesk)(title=Network Engineer))     either title
(&(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))   enabled users only
```

On Windows: `Get-ADUser -Filter * -SearchBase "OU=Staff,DC=corp,DC=example,DC=com"`; on Linux:
`ldapsearch -H ldap://dc1 -b "OU=Staff,DC=corp,DC=example,DC=com" "(department=IT)"`.

## 3. Groups

Permissions go to **groups**, never to individual users. When Thandi moves from IT to Finance you
change two group memberships, not fifty access lists.

- **Security groups** can be given permissions; **distribution groups** are only email lists.
- **Scopes** decide where a group can be used and who can be in it. The classic recipe is **AGDLP**:
  **A**ccounts go into **G**lobal groups (by role, e.g. "IT Staff"), global groups go into **D**omain
  **L**ocal groups (by resource, e.g. "FileServer-Projects-Modify"), and **P**ermissions are given to
  the domain local group.
- Groups **nest**. At logon the DC expands every nested membership and puts all the group SIDs
  into the user's **access token**. That is why group changes apply only after the user logs on
  again (or the Kerberos ticket is renewed).

### Example 1: a domain as a tree

[`examples/directory.py`](examples/directory.py) builds the domain above, runs LDAP-style searches,
expands nested groups and locates a domain controller:

```console
1. Thandi's distinguished name:
   CN=Thandi Nkosi,OU=IT,OU=Staff,DC=corp,DC=example,DC=com
2. Logon names: CORP\thandi  or  thandi@corp.example.com

3. LDAP searches (base, scope, filter):
   base OU=Staff, subtree, (&(objectClass=user)(department=IT)) -> ['Ben Dlamini', 'Thandi Nkosi']
   base OU=Staff, one level, (objectClass=*)                     -> ['Finance', 'IT']

4. Nested groups: Thandi is directly in 'IT Staff' only, but her access token contains:
   - IT Staff
   - Remote Desktop Users
   - Server Admins
```

## 4. How a computer finds a domain controller

A domain-joined laptop does not have a DC's address configured anywhere. It asks **DNS** for SRV
records (lecture 5) that every DC registers:

```text
_ldap._tcp.dc._msdcs.corp.example.com                 every DC in the domain
_ldap._tcp.CapeTown._sites.dc._msdcs.corp.example.com DCs in the Cape Town site
_kerberos._tcp.dc._msdcs.corp.example.com             every KDC
```

**Sites** map IP subnets to physical locations. A laptop in Cape Town uses the Cape Town DC instead
of crossing the WAN to Johannesburg; a site without a DC falls back to any DC.

```console
5. Finding a domain controller with DNS SRV records:
   a laptop in the Cape Town site uses   dc-cpt.corp.example.com
   a laptop in a site without a DC uses  dc1.corp.example.com
```

The consequence for network engineers: **if clients cannot resolve the domain's DNS records, nothing
in AD works**. The DHCP scope (lecture 7) must hand out the DCs (or DNS servers that forward to them)
as DNS servers, never a public resolver such as 8.8.8.8. Test with
`nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.example.com` or `nltest /dsgetdc:corp.example.com`.

## 5. Kerberos

Kerberos (RFC 4120) authenticates with **tickets** instead of passwords. The **Key Distribution
Center** (KDC) runs on every DC and shares a secret key with every account: a user's key is derived
from the password, a server's key from its computer account, and the KDC's own key belongs to the
special `krbtgt` account.

```mermaid
sequenceDiagram
    participant L as Laptop (Thandi)
    participant K as KDC (on the DC)
    participant S as File server
    L->>K: AS-REQ: "thandi" + timestamp encrypted with Thandi's key
    K->>L: AS-REP: TGT (sealed with krbtgt key) + session key (sealed with Thandi's key)
    L->>K: TGS-REQ: TGT + authenticator + "cifs/fileserver"
    K->>L: TGS-REP: service ticket (sealed with the file server's key)
    L->>S: AP-REQ: service ticket + authenticator
    S->>L: access granted (the server checked the ticket itself)
```

1. **AS exchange** (authentication service). The laptop proves it knows the password by encrypting
   the current time with Thandi's key (*pre-authentication*). It receives a **ticket-granting
   ticket** (TGT), valid for about 10 hours, that only the KDC can read.
2. **TGS exchange** (ticket-granting service). For each service, the laptop shows its TGT and receives
   a **service ticket** sealed with *that service's* key. The ticket contains the user's identity and
   group memberships.
3. **AP exchange** (application). The laptop hands the service ticket to the file server, which opens
   it with its own key. The server **does not contact the DC**: if the ticket opens and is not
   expired, it is genuine.

Every request also carries an **authenticator**: the current time sealed with the session key. A
copied ticket replayed later fails because its authenticator is too old. This is why AD requires
clocks within **5 minutes** of each other, and why every domain member syncs time from the DCs
(`w32tm /query /status`). A wrong clock is a classic cause of mysterious logon failures.

### Example 2: a logon, step by step

[`examples/kerberos.py`](examples/kerberos.py) implements the three exchanges (with a toy cipher;
real Kerberos uses AES) and shows what is rejected:

```console
Logging on and opening the file server:
  correct password                             welcome thandi, groups ['IT Staff', 'Server Admins']
  wrong password                               REJECTED: integrity check failed: wrong key or tampered data
  laptop clock 10 minutes fast                 REJECTED: clock skew too great

Attacks on the tickets themselves:
  tampered TGT                                 REJECTED: integrity check failed: wrong key or tampered data
  TGT used 11 hours later                      REJECTED: TGT expired: log on again

8 messages crossed the network; the password appears in none of them.
```

On Windows, `klist` lists your current tickets; `klist purge` discards them so the next access asks
for new ones (and picks up new group memberships).

### When Kerberos is not used

If a client connects by **IP address** instead of name, or the service has no registered **service
principal name** (SPN), Windows falls back to **NTLM**, an older challenge-response protocol that is
weaker (relay and pass-the-hash attacks). Modern guidance is to audit and then restrict NTLM.

## 6. Securing AD

AD is the key to everything in a Windows network, so attackers target it first.

- **Tiered administration**: domain admin accounts log on only to DCs, never to ordinary laptops where
  their credentials could be stolen from memory. Admins use a separate, ordinary account for email.
- **Least privilege**: delegate tasks on OUs (password resets, joining computers) instead of making
  people domain admins.
- **Watch the dangerous attacks**: *Kerberoasting* (requesting service tickets and cracking weak
  service-account passwords offline: use long random passwords or group managed service accounts),
  *pass-the-hash*, and *golden tickets* (forged TGTs after the `krbtgt` key is stolen: reset it twice
  after a compromise).
- **Protect LDAP**: require LDAP signing and use LDAPS (636); never allow anonymous binds.
- **Network**: DCs belong in a protected server segment; only the ports above should reach them.

## Key takeaways

- A directory gives one identity per person and one place to authenticate; AD = LDAP + Kerberos + DNS.
- Objects live in a tree; the distinguished name is the path. OUs organise and delegate; groups grant
  access.
- Give permissions to groups (AGDLP); nested groups expand into the access token at logon.
- Clients find DCs through DNS SRV records, so broken DNS means broken AD.
- Kerberos uses tickets; servers verify them without the DC; clocks must agree within 5 minutes.

## Exercises

1. On a domain-joined Windows machine, run `whoami /fqdn`, `whoami /groups` and `klist`. Which groups
   came from nesting?
2. Write the DN of a computer `SRV-DB01` in `OU=Servers,OU=Datacentre` of the domain `uni.ac.za`.
3. In `directory.py`, make "Remote Desktop Users" a member of "IT Staff" (a cycle). Does
   `effective_groups` still terminate? Why?
4. In `directory.py`, add a Durban site with its own DC record and check that a Durban laptop
   chooses it.
5. In `kerberos.py`, change `MAX_SKEW` to 15 minutes. Which line of output changes, and what does this
   cost in security?
6. Explain to a colleague why connecting to `\\10.0.0.5\share` might use NTLM while
   `\\fileserver\share` uses Kerberos.

## References

- Neuman, C., Yu, T., Hartman, S. & Raeburn, K. 2005. *The Kerberos Network Authentication Service
  (V5)*. RFC 4120. <https://www.rfc-editor.org/rfc/rfc4120>
- Zeilenga, K. (ed.). 2006. *Lightweight Directory Access Protocol (LDAP): Technical Specification
  Road Map*. RFC 4510. <https://www.rfc-editor.org/rfc/rfc4510>
- Smith, M. & Howes, T. (eds.). 2006. *LDAP: String Representation of Search Filters*. RFC 4515.
  <https://www.rfc-editor.org/rfc/rfc4515>
- Gulbrandsen, A., Vixie, P. & Esibov, L. 2000. *A DNS RR for specifying the location of services
  (DNS SRV)*. RFC 2782. <https://www.rfc-editor.org/rfc/rfc2782>
- Microsoft Learn. *Active Directory Domain Services overview*.
  <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview>
- Microsoft Learn. *Best practices for securing Active Directory*.
  <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory>

[Course index](../README.md) · Previous: [Lecture 7 · DHCP](../07-dhcp/README.md) ·
Next: [Lecture 9 · Group Policy](../09-group-policy/README.md)
