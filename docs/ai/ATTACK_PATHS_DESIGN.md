# Attack paths: design and first rule catalog (for review)

Status: approved and built (internal/attack, internal/semantics/attack_rules.json,
the explorer's Attack paths section, the plan_attack_paths MCP tool and
`amass lens attack`). The rules are documented in
ATTACK_RULES.md, generated from the catalog.

Decisions made in review: all twenty rules; people are counted, never
named; a path is as likely as its weakest step, ranked by likelihood, then
impact; a CVE in CISA's known-exploited catalog rates high (Amass's
vulnerability data already marks those). In building, exposed login pages
and webmail joined rule 7 (they are the most common exposed logins), each
rule became one step gathering all its findings (so the paths stay few),
and rule 19 reads a domain that is both unlocked and expiring.

## What it is

Amass already finds weaknesses one at a time: a name whose alias points at a
service nobody holds, a mail domain anyone can spoof, a VPN gateway with known
vulnerabilities, a leaked password. An attack path chains such findings into
what an attacker could do with them, step by step, from a way in to an
outcome. For example: "anyone can send mail as acme.example (no DMARC), and
the database holds 40 staff mailboxes, so a phishing message would reach
staff looking like it came from the organization."

It is written for two readers at once:

- **Plain language** for anyone: what could happen, and why we think so.
- **ATT&CK** for security staff: each step names its MITRE ATT&CK tactic and
  technique (for example T1566.001, Spearphishing Attachment).

## Principles

1. **Plan only.** It describes what could be done. It never tests, probes,
   exploits or contacts anything, and it gives no commands, payloads or
   exploit detail: only the technique's name and number.
2. **Evidence only.** Every step rests on a finding of an existing lens, and
   cites the stored assets and relations behind it (the same "witness"
   records the signals use). No step is inferred from nothing.
3. **Honest about certainty.** Each step says whether its finding is
   confirmed (for example, the takeover check matched a service's
   "unclaimed" page) or only possible (the alias points at a provider that
   can be claimed), and a path is never more certain than its weakest step.
4. **Every path says how to break it.** Each step carries the fix that
   removes it, so the defender's reading of a path is a to-do list.
5. **Owned assets only.** A path starts from what the organization controls
   (the controlled footprint, and domains in scope or admitted). It never
   builds paths through assets the lenses do not tie to the organization.

## How a path is built

A rule turns one kind of lens finding into a **step**: a precondition (a
state the attacker must already be in, or none for a way in), the finding,
and the state it leads to. Paths are chains of steps, from a way in to an
outcome.

The states are kept few on purpose:

| State | Meaning |
| --- | --- |
| `recon` | Knows more of the organization's layout than it publishes |
| `trusted-name` | Controls content on a name the organization's users trust |
| `mail-as-org` | Can send mail that passes as the organization's |
| `phishing-domain` | Holds a domain that passes for the organization's |
| `credentials` | Holds working credentials for an account |
| `login-surface` | Can reach an interface that accepts credentials |
| `foothold` | Runs code on, or controls, an internet-facing system |
| outcome: `data` | Reads data the organization holds |
| outcome: `people` | Deceives staff, students or customers in the organization's name |
| outcome: `infrastructure` | Controls the organization's systems or names |

**Scoring.** Each step has a likelihood: high when its finding is
confirmed, medium when likely, low when only possible; lowered when its
evidence is stale (not seen again when its asset was). A path's likelihood
is its weakest step's. Its impact comes from its outcome and the assets it
reaches (a login page, a mail domain, a database). Paths are ranked by
likelihood, then impact, and the explorer shows the top ones first.

**In the explorer.** The Attack paths window (View > Overlays) draws each path
as a chain of red arrows through the real assets it uses. Clicking a step
shows the plain-language step, its ATT&CK technique, the finding and the
relations it rests on, how sure it is, and the fix. A "Defender view" lists
the fixes that break the most paths first.

**Catalog.** The rules live in `internal/semantics/attack_rules.json`, like
the signal catalog: each with its ID, title, tactic and technique, the lens
finding kinds it reads, its precondition and result, a plain-language
template, its fix, and what can make it mislead. A generated
`docs/ai/ATTACK_RULES.md` documents them.

**ATT&CK as it is.** `internal/semantics/attack_techniques.json` is
ATT&CK as the rules cite it, taken from one version of ATT&CK's own data
(`attack_version`): every tactic by its ID, and each technique the rules
cite with its name and the tactics it belongs to. A rule's `tactic` is
the tactic of its step; its techniques are what the step uses, from
whichever tactics: forged mail is a step of Initial Access that uses
Phishing and, from Stealth, Email Spoofing. So a technique's tactics are
read from the table (`semantics.ATTACK`, `Catalog.TechniqueTactics`) and
never from the rule that cites it: a STIX attack pattern is written in
the kill-chain phases of its own tactics. `TestAttackRulesCiteATTACKAsItIs`
holds the rules to the table: a rule's tactic is one of ATT&CK's, and a
rule cites only a listed technique, by that name. A technique ATT&CK has
revoked or deprecated is not listed, so citing one fails. A rule with no
technique to name cites its tactic by ID (`TA0008`), which no export
writes as a technique. When ATT&CK publishes a version, compare the
table with `enterprise-attack.json` of MITRE's `attack-stix-data`
repository, then change the table, its version and the rules together.

## First rule set

Each rule reads findings the lenses already make (lens and finding kind
shown).

### Ways in

| # | Rule | Reads | Leads to | ATT&CK |
| --- | --- | --- | --- | --- |
| 1 | **Claimable alias.** A name's alias points at a service account nobody holds; whoever claims it serves content on the organization's name | dangling: `confirmed_takeover` (high), `claimable_alias` (medium) | `trusted-name` | T1584.001 Compromise Infrastructure: Domains |
| 2 | **Expired domain still in use.** A domain the organization's names, mail or name servers still point at has lapsed and can be registered by anyone | dangling: `expired_domain`; domains: `expired` (with live references) | `trusted-name` | T1583.001 Acquire Infrastructure: Domains |
| 3 | **Mail anyone can send.** A domain that sends mail has no DMARC, only monitoring DMARC, or an SPF record that allows anyone | email: `no_dmarc`, `dmarc_monitor_only`, `spf_allows_anyone`, `no_spf` | `mail-as-org` | T1566 Phishing; T1684.002 Email Spoofing; T1684.001 Impersonation |
| 4 | **Unprotected domain that sends no mail.** A domain with no mail and no "reject" policy can still be forged as a sender | email: `unprotected_non_mail_domain` | `mail-as-org` (low) | T1566 Phishing |
| 5 | **Lookalike held by someone else.** A domain that reads as the organization's is registered to another party | lookalikes: `other` | `phishing-domain` | T1583.001 Acquire Infrastructure: Domains |
| 6 | **Exposed remote access.** Remote shells, VPN gateways or network devices answer from the internet | exposure: `remote_access`, `network_gateways` | `login-surface` | T1133 External Remote Services |
| 7 | **Exposed management or build systems.** Infrastructure management, monitoring, hosting panels or CI/CD answer from the internet | exposure: `management`, `monitoring`, `hosting_panels`, `ci_cd` | `login-surface` | T1133 External Remote Services |
| 8 | **Software with known vulnerabilities.** A service runs a version with published CVEs that are not settled by the distribution | vulnerable: CVEs (high when the CVE is known exploited, else medium) | `foothold` | T1190 Exploit Public-Facing Application |
| 9 | **Unsupported software.** A service runs software past its end of support | exposure: `unsupported_software` | `foothold` (low) | T1190 Exploit Public-Facing Application |
| 10 | **Leaked credentials.** Credentials for the organization's accounts appear in breach data or in URLs | exposure: `leaked_credentials`, `url_credentials` | `credentials` | T1078 Valid Accounts; T1552 Unsecured Credentials |
| 11 | **Exposed files.** Repository metadata, backups or configuration files are served from the organization's sites | exposure: `exposed_files` | `credentials` (low), `recon` | T1552.001 Credentials In Files |
| 12 | **DNS that tells too much.** A name server answers zone transfers, or TXT records disclose internal details | domains: `zone_transfer`; exposure: `internal_details_in_dns` | `recon` | T1590.002 Gather Victim Network Information: DNS |

### Moving on

| # | Rule | Needs | Reads | Leads to | ATT&CK |
| --- | --- | --- | --- | --- | --- |
| 13 | **Credentials meet a login.** Leaked credentials and an exposed login for the same organization (a webmail, a VPN, an admin page) | `credentials` + `login-surface` | the two findings, joined by the organization | `foothold` or outcome `data` (webmail: T1114 Email Collection) | T1078 Valid Accounts |
| 14 | **Weak login page.** A login page served without HTTPS redirect, with insecure cookies or plaintext forms lets credentials be caught in transit | `login-surface` | headers: `login_page_unhardened`, `no_https_redirect`, `insecure_cookie`; exposure: `plaintext_forms` | `credentials` (low) | T1557 Adversary-in-the-Middle |
| 15 | **Certificate users click past.** An expired, self-issued or mismatched certificate on a login page teaches users to accept warnings | `login-surface` | certificates: `expired`, `self_issued`, `name_mismatch` | `credentials` (low) | T1557 Adversary-in-the-Middle |

### Outcomes

| # | Rule | Needs | Reads | Outcome | ATT&CK |
| --- | --- | --- | --- | --- | --- |
| 16 | **Phishing the organization's people.** Mail or a domain that passes as the organization's, and people the database knows (staff mailboxes, contacts) | `mail-as-org` or `phishing-domain` or `trusted-name` | contacts: mailboxes and people of the organization | `people` | T1566.001/.002 Spearphishing; T1598 Phishing for Information |
| 17 | **Data in an open bucket.** A storage bucket the organization's pages load from is publicly readable | none | exposure: `public_bucket` | `data` | T1530 Data from Cloud Storage |
| 18 | **Exposed databases.** A database or data store answers from the internet | none | exposure: `databases` | `data` | T1190 Exploit Public-Facing Application |
| 19 | **Taking over the organization's names.** A domain without a transfer lock whose registration is expiring, or control of a name server's domain | none | domains: `no_transfer_lock` with `expiring`; dangling: `expired_domain` on a name server | `infrastructure` | T1584.001 Compromise Infrastructure: Domains |
| 20 | **Foothold to systems.** A foothold on a system in the organization's own network (not a hosting provider's) | `foothold` | network lens: the address is in the organization's own netblock | `infrastructure` | TA0008 Lateral Movement |

Rule 20 marks where the graph stops being able to say more: Amass sees the
outside of the network, so a path that reaches inside ends there, saying so.
