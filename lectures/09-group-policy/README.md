# Lecture 9 · Group Policy

## Learning goals

By the end of this lecture you can:

1. explain what **Group Policy** is and how it configures thousands of Windows machines from one place;
2. describe where a **Group Policy Object** (GPO) lives (Active Directory and SYSVOL) and how clients
   fetch it over the network;
3. predict which setting wins using the **LSDOU** order, link order, **block inheritance**,
   **enforced** links and **security filtering**;
4. explain **when** a change reaches a computer (replication and the refresh interval), and use
   `gpupdate` and `gpresult` to troubleshoot;
5. name the policies that matter most for network and security engineers.

## 1. What Group Policy does

Lecture 8 gave every user and computer an identity in Active Directory. **Group Policy** uses that
structure to *configure* them: password rules, screen locks, firewall rules, proxy settings, mapped
drives, Wi-Fi profiles, certificates, software installation, scripts and hundreds of other settings.
An administrator edits one GPO and every computer in scope applies it, without anyone touching the
machines.

A GPO has two halves:

- **Computer Configuration** applies to *computers*, at startup and in the background. It follows
  the OU of the **computer** object.
- **User Configuration** applies to *users*, at logon and in the background. It follows the OU of the
  **user** object.

So Thandi logging on to a lab PC gets the user settings of *her* OU and the computer settings of the
*lab PC's* OU. (Loopback processing changes this for kiosks and labs; see the references.)

Each half has **Policies** (enforced; the user cannot change them, and they disappear when the GPO no
longer applies) and **Preferences** (initial values the user can change, plus item-level targeting,
for example "map this drive only on laptops in the 10.20.0.0/16 subnet").

## 2. Where a GPO lives, and how it travels

A GPO is stored in two places, which must agree:

| Part | Where | Contents | Replicated by |
|---|---|---|---|
| Group Policy **container** (GPC) | Active Directory, `CN=Policies,CN=System,DC=corp,...` | name, links, version number, security filtering | AD replication |
| Group Policy **template** (GPT) | the SYSVOL share: `\\corp.example.com\SYSVOL\corp.example.com\Policies\{GUID}` | the settings files (`registry.pol`, scripts, `GptTmpl.inf`) | DFS Replication |

```mermaid
sequenceDiagram
    participant C as Laptop
    participant D as DNS
    participant DC as Domain controller
    C->>D: SRV _ldap._tcp.<site>._sites.dc._msdcs.corp.example.com
    D->>C: dc-jhb.corp.example.com
    C->>DC: Kerberos (88): tickets for the computer or user
    C->>DC: LDAP (389): which GPOs are linked to my site, domain and OUs? versions?
    C->>DC: SMB (445): read the changed GPOs from \\corp.example.com\SYSVOL
    C->>C: client-side extensions apply the settings
```

Every step is a network dependency, which makes Group Policy failures a networking problem as often
as a Windows one. A firewall that blocks SMB to the DCs, a broken DNS SRV record or a 10-minute clock
difference (Kerberos, lecture 8) all show up as "the policy does not apply". Windows also measures the
link to the DC; over a **slow link** (below 500 kbit/s by default) it skips heavy extensions such as
software installation and folder redirection.

## 3. Which setting wins

GPOs can be linked to a **site**, a **domain** or an **OU** (not to a group, and not to the default
`Users` or `Computers` containers, which are not OUs). A computer collects the GPOs linked to every
container above it and applies them in the order **L, S, D, OU** (local policy, site, domain, then
each OU from the top down). Each GPO overwrites settings from the ones before it, so **the closest
container wins**.

```mermaid
flowchart LR
    L[Local policy] --> S[Site] --> D[Domain] --> P[Parent OU] --> C[Child OU]
    C --> R[Result: last writer wins]
```

Four rules change that default:

1. **Link order.** Several GPOs on one container are applied from the highest link-order number to
   link order 1, so link order 1 wins.
2. **Block inheritance.** An OU can block everything linked above it (site, domain and parent OUs).
   Use it sparingly: it also blocks the security settings you wanted everyone to have.
3. **Enforced.** An enforced link cannot be blocked, and its settings beat every GPO below it. If two
   enforced links conflict, the one *higher* in the tree wins. Use it for the few settings that must
   hold everywhere, such as security baselines.
4. **Security filtering.** A GPO applies only to users or computers that have the *Read* and *Apply
   group policy* permissions on it (by default, Authenticated Users). Remove Authenticated Users and
   add a group to target only that group. **WMI filters** go further and test the machine itself, for
   example "Windows 11 laptops only".

Account policies (password length, lockout) for domain accounts are the exception: they take effect
only from GPOs linked to the **domain**. Use fine-grained password policies for exceptions.

### Example 1: the resultant set of policy

[`examples/gpo_processing.py`](examples/gpo_processing.py) links eight GPOs to a site, the domain and
four OUs, then computes what three users end up with, like `gpresult /r` does:

```console
RSoP for CORP\thandi  (site Johannesburg, OU=IT,OU=Staff)
  applied   JHB Proxy              from Site: Johannesburg
  applied   Default Domain Policy  from corp.example.com
  denied    Finance Drive          from OU=Staff             security filtering: ['Finance Team']
  applied   Staff Baseline         from OU=Staff
  applied   IT Legacy              from OU=IT,OU=Staff
  applied   IT Tools               from OU=IT,OU=Staff
  applied   Security Baseline      from corp.example.com [enforced]
  setting                  value                  winning GPO
  Drive H:                 \\fs1\home             Staff Baseline
  PowerShell scripts       signed only            Security Baseline
  Proxy server             proxy-jhb:8080         JHB Proxy
  Screen lock (minutes)    30                     IT Tools
  USB storage              blocked                Security Baseline
  Wallpaper                staff.jpg              Staff Baseline

RSoP for CORP\student01  (site Johannesburg, OU=Labs)
  applied   Student Labs           from OU=Labs
  applied   Security Baseline      from corp.example.com [enforced]
  blocked   JHB Proxy              from Site: Johannesburg   block inheritance
  blocked   Default Domain Policy  from corp.example.com     block inheritance
```

Read Thandi's screen lock: 15 (domain), then 10 (Staff), then 5 (IT Legacy, link order 2), then 30
(IT Tools, link order 1). Her OU set "USB storage: allowed", but the enforced Security Baseline was
applied last and blocked it. The lab OU blocks inheritance, so students lose the proxy too, but not
the enforced baseline.

## 4. When a change arrives

- At **startup** a computer applies computer policy; at **logon** the user's policy is applied.
- After that, a **background refresh** runs every **90 minutes plus a random offset of 0 to 30
  minutes** (domain controllers: every 5 minutes). The client compares each GPO's version number with
  the one it applied last and only re-applies GPOs that changed (security settings are re-applied
  every 16 hours regardless).
- Some settings, such as software installation and folder redirection, apply only at startup or logon.
- Before any of this, the change must **replicate** to the client's DC. Within a site this takes
  seconds; between sites it follows the site link schedule (default: every 180 minutes).

### Example 2: why the laptop has not got it yet

[`examples/refresh.py`](examples/refresh.py) follows two laptops through a day after an
administrator changes a GPO at 10:00 in Johannesburg:

```console
10:00  admin       edits 'Staff Baseline' on DC-JHB: version 4 -> 5
10:30  laptop-cpt  gpupdate /force     asks DC-CPT  -> version 4 unchanged: re-apply it anyway (that is what /force does)
11:33  laptop-jhb  background refresh  asks DC-JHB  -> version 5 is new: apply it
11:48  laptop-cpt  background refresh  asks DC-CPT  -> version 4 unchanged: skip
12:00  DC-JHB      replicates the change to DC-CPT (site link schedule)
13:18  laptop-cpt  background refresh  asks DC-CPT  -> version 5 is new: apply it

laptop-jhb applied the change at 11:33, 93 minutes after the edit
laptop-cpt applied the change at 13:18, 198 minutes after the edit
```

`gpupdate /force` in Cape Town at 10:30 re-applied the *old* version: its DC did not have the new one
yet. Check replication first (`repadmin /showrepl`, `repadmin /syncall`), then refresh the client.

## 5. Troubleshooting

| Command | What it tells you |
|---|---|
| `gpupdate /force` | re-applies all policy now (add `/boot` or `/logoff` if a setting needs it) |
| `gpresult /r` | which GPOs applied or were filtered out, for the computer and the user |
| `gpresult /h report.html` | the full RSoP with every setting and its winning GPO |
| `Get-GPResultantSetOfPolicy`, `Get-GPInheritance` | the same from PowerShell (GroupPolicy module) |
| Event Viewer: *Applications and Services Logs > Microsoft > Windows > GroupPolicy > Operational* | each processing step, its DC, its timing and its errors |
| `nltest /dsgetdc:corp.example.com`, `Test-NetConnection dc1 -Port 445` | DC discovery and SMB reachability |

Typical causes: the object is in the wrong OU (or still in the default `Computers` container),
security filtering excludes it, a WMI filter is false, a block or enforcement you forgot, replication
not finished, or the network dependencies of section 2.

## 6. Policies network and security engineers care about

- **Windows Defender Firewall with Advanced Security**: the same rules on every machine (lecture 6).
- **Wired and wireless network (802.1X) policies**: Wi-Fi profiles and port authentication with
  machine certificates.
- **Certificate auto-enrolment** and **trusted root certificates** (for TLS inspection or internal
  PKI).
- **Proxy and DNS client settings**: DNS suffix search lists, DNS over HTTPS policy.
- **Security baselines**: Microsoft's and CIS's recommended settings, imported as GPOs; disabling
  LLMNR and NetBIOS name resolution, restricting NTLM, SMB signing.
- **Windows Update / WSUS** targets and maintenance windows.

Microsoft Intune does the same job for machines joined to Entra ID instead of AD, over HTTPS rather
than LDAP and SMB; many organisations run both during a migration.

## Key takeaways

- A GPO is a bundle of settings in AD (GPC) and SYSVOL (GPT), linked to sites, domains and OUs.
- Processing order is LSDOU and the last writer wins; link order 1 wins inside a container.
- Block inheritance drops what is linked above; enforced links survive blocks and beat what is below.
- Security filtering and WMI filters decide who a GPO applies to.
- A change needs replication to the client's DC and then a refresh (90 + 0-30 minutes).
- Group Policy depends on DNS, Kerberos, LDAP and SMB, so many "policy" problems are network problems.

## Exercises

1. On a domain-joined machine, run `gpresult /r` and `gpresult /h report.html`. Which GPOs were
   denied, and why?
2. In `gpo_processing.py`, swap the link order of "IT Tools" and "IT Legacy". What is Thandi's screen
   lock now?
3. Enforce "Staff Baseline" as well. Which wallpaper does Thandi get, and which screen lock? Explain
   with the "higher enforced link wins" rule.
4. Add a WMI-filter-like condition to the `GPO` class (for example a set of allowed operating systems)
   and a laptop that does not match it.
5. In `refresh.py`, change `INTERSITE_EVERY` to 15 minutes. When does the Cape Town laptop get the
   change now? What is the cost of replicating that often over a slow WAN link?
6. A user says "my mapped drive disappeared after I moved departments". Write down three hypotheses and
   the command that tests each one.

## References

- Microsoft Learn. *Group Policy overview*.
  <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview>
- Microsoft Learn. *Group Policy processing*.
  <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing>
- Microsoft Learn. *gpresult* and *gpupdate* command references.
  <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult>
- Microsoft Learn. *Loopback processing of Group Policy*.
  <https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/loopback-processing-of-group-policy>
- Microsoft Learn. *Windows security baselines*.
  <https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines>
- Center for Internet Security. *CIS Benchmarks for Microsoft Windows*. <https://www.cisecurity.org/cis-benchmarks>

[Course index](../README.md) · Previous: [Lecture 8 · Active Directory](../08-active-directory/README.md) ·
Next: [Lecture 10 · Software-defined networking](../10-software-defined-networking/README.md)
