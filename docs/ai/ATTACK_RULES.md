# Attack-path rules

<!-- Generated from internal/semantics/attack_rules.json. Edit that file, not this one. -->

Amass chains the findings its lenses already make into attack paths: what an attacker could do with them, step by step, from a way in to an outcome. The paths only describe; nothing tests, probes or contacts anything, and every step rests on a lens finding. A path is as likely as its weakest step; paths are ranked by likelihood, then impact. People are counted, never named. See ATTACK_PATHS_DESIGN.md for the design.

## States and outcomes

| Name | Meaning | Impact |
| --- | --- | --- |
| `credentials` | holds working credentials for an account | 1.5 |
| `foothold` | runs code on, or controls, an internet-facing system | 2 |
| `login-surface` | can reach an interface that accepts credentials | 1 |
| `mail-as-org` | can send mail that passes as the organization's | 1.5 |
| `phishing-domain` | holds a domain that passes for the organization's | 1 |
| `recon` | knows more of the organization's layout than it publishes | 0.5 |
| `trusted-name` | controls content on a name the organization's users trust | 1.5 |
| outcome `data` | reads data the organization holds | 3 |
| outcome `infrastructure` | controls the organization's systems or names | 3 |
| outcome `people` | deceives staff, students or customers in the organization's name | 2 |

## Ways in

### 1. Claimable alias

`claimable-alias` · Resource Development · T1584.001 Compromise Infrastructure: Domains

**Reads:** the dangling lens's `confirmed_takeover` (high)

**Reads:** the dangling lens's `claimable_alias` (medium)

**Leads to:** `trusted-name`

**In plain language:** An alias of {examples} points at a service account nobody holds: whoever claims that account serves their own content on the organization's name.

**Fix:** Remove the alias records, or claim the service account back, for each name listed.

**When it can mislead:**

- The service may have reserved the name although its page reads as unclaimed.
- The alias may be kept on purpose while a service is moved.

### 2. Expired domain still in use

`expired-domain-in-use` · Resource Development · T1583.001 Acquire Infrastructure: Domains

**Reads:** the dangling lens's `expired_domain` (high)

**Reads:** the dangling lens's `expiring_domain` (low)

**Reads:** the domains lens's `expired` (medium)

**Leads to:** `trusted-name`

**In plain language:** {examples} lapsed (or is about to) while the organization's names, mail or name servers still rely on it: anyone who registers it inherits that trust.

**Fix:** Renew the domain, or remove every record that still points at it.

**When it can mislead:**

- The registry may still hold the domain in its grace period, so only the owner can renew it for now.
- The registration date stored may be older than the registry's.

### 3. Mail anyone can send

`mail-anyone-can-send` · Initial Access · T1566 Phishing; T1684.002 Social Engineering: Email Spoofing; T1684.001 Social Engineering: Impersonation

**Reads:** the email lens's `no_dmarc`, `spf_allows_anyone` (high)

**Reads:** the email lens's `dmarc_monitor_only`, `no_spf` (medium)

**Leads to:** `mail-as-org`

**In plain language:** {examples} sends mail without a policy that makes receivers reject forgeries: a message forged in its name is likely to be delivered.

**Fix:** Publish SPF and DKIM for every sending service, then move DMARC to p=quarantine or p=reject.

**When it can mislead:**

- Some receivers filter forgeries on their own, whatever the domain publishes.

### 4. Unprotected domain that sends no mail

`unprotected-non-mail-domain` · Initial Access · T1566 Phishing

**Reads:** the email lens's `unprotected_non_mail_domain` (low)

**Leads to:** `mail-as-org`

**In plain language:** {examples} sends no mail but does not say so: mail forged in its name is not refused.

**Fix:** Publish "v=spf1 -all" and a DMARC record with p=reject for each domain that sends no mail.

**When it can mislead:**

- A domain nobody recognizes makes a poor disguise, so the step is rated low.

### 5. Lookalike held by someone else

`lookalike-held-by-other` · Resource Development · T1583.001 Acquire Infrastructure: Domains

**Reads:** the lookalikes lens's `clone` (high)

**Reads:** the lookalikes lens's `mail` (medium)

**Reads:** the lookalikes lens's `other` (low)

**Leads to:** `phishing-domain`

**In plain language:** {examples} reads as the organization's domain but is held by another party.

**Fix:** Have the registrar or a takedown service act on the lookalikes that copy the organization's pages or receive mail, and register the most convincing ones yourself.

**When it can mislead:**

- A lookalike can be another legitimate organization's own name.

### 6. Exposed remote access

`exposed-remote-access` · Initial Access · T1133 External Remote Services

**Reads:** the exposure lens's `remote_access`, `network_gateways` (medium)

**Leads to:** `login-surface`

**In plain language:** Remote shells, VPN gateways or network devices answer from the internet: {examples}.

**Fix:** Put remote access behind a VPN or an identity-aware proxy, and require multi-factor sign-in.

**When it can mislead:**

- A gateway may already require multi-factor sign-in, which the stored answers cannot show.

### 7. Exposed management, build systems and logins

`exposed-management-and-logins` · Initial Access · T1133 External Remote Services; T1078 Valid Accounts

**Reads:** the exposure lens's `cluster_management` (high)

**Reads:** the exposure lens's `management`, `ci_cd`, `hosting_panels` (medium)

**Reads:** the exposure lens's `monitoring`, `login_pages`, `webmail` (low)

**Leads to:** `login-surface`

**In plain language:** Interfaces that accept a sign-in answer from the internet: {examples}.

**Fix:** Keep management, monitoring and build systems off the internet; require multi-factor sign-in on the logins that must stay.

**When it can mislead:**

- A login page is meant to be reachable; it matters when credentials for it leak or it is weakly protected.

### 8. Software with known vulnerabilities

`known-vulnerable-software` · Initial Access · T1190 Exploit Public-Facing Application

**Reads:** the vulns lens's `known_exploited` (high)

**Reads:** the vulns lens's `cve` (medium)

**Leads to:** `foothold`

**In plain language:** Internet-facing software runs versions with published vulnerabilities: {examples}.

**Fix:** Update the software listed, first where a CVE is in CISA's known-exploited catalog.

**When it can mislead:**

- The version is read from what the service announces; a distribution may have patched it without changing the number.

### 9. Unsupported software

`unsupported-software` · Initial Access · T1190 Exploit Public-Facing Application

**Reads:** the exposure lens's `unsupported_software` (low)

**Leads to:** `foothold`

**In plain language:** Software past its maker's end of support answers from the internet: {examples}.

**Fix:** Move the software listed to a supported release line.

**When it can mislead:**

- A distribution may still backport fixes to the release line.

### 10. Leaked credentials

`leaked-credentials` · Credential Access · T1078 Valid Accounts; T1552 Unsecured Credentials

**Reads:** the exposure lens's `leaked_credentials`, `url_credentials` (high)

**Leads to:** `credentials`

**In plain language:** Keys, tokens or passwords of the organization are published: {examples}.

**Fix:** Rotate every credential listed, then find and close how it was published.

**When it can mislead:**

- A credential may have been rotated already; the finding cannot test it, by design.

### 11. Exposed files

`exposed-files` · Credential Access · T1552.001 Unsecured Credentials: Credentials In Files

**Reads:** the exposure lens's `exposed_files` (low)

**Leads to:** `credentials`

**In plain language:** Source control, environment or configuration files are served to anyone: {examples}.

**Fix:** Stop serving the files listed, and rotate any secret they held.

**When it can mislead:**

- A file may hold no secret; the step is rated low until one is found in it.

### 12. DNS that tells too much

`dns-tells-too-much` · Reconnaissance · T1590.002 Gather Victim Network Information: DNS

**Reads:** the domains lens's `zone_transfer` (high)

**Reads:** the exposure lens's `internal_details_in_dns` (medium)

**Leads to:** `recon`

**In plain language:** DNS gives away more of the organization's layout than it publishes: {examples}.

**Fix:** Refuse zone transfers to anyone but the secondary name servers, and remove internal details from public TXT records.

## Moving on

### 13. Credentials meet a login

`credentials-meet-a-login` · Initial Access · T1078 Valid Accounts

**Needs:** `credentials` and `login-surface`

**Leads to:** `foothold`

**In plain language:** With those credentials and that exposed login, someone could sign in as the organization's own user.

**Fix:** Rotate the leaked credentials and require multi-factor sign-in on the exposed login: either breaks this step.

**When it can mislead:**

- The credentials may belong to a different system than the login.

### 14. Weak login page

`weak-login-page` · Credential Access · T1557 Adversary-in-the-Middle

**Needs:** `login-surface`

**Reads:** the headers lens's `login_page_unhardened`, `no_https_redirect`, `insecure_cookie` (low)

**Reads:** the exposure lens's `plaintext_forms` (medium)

**Leads to:** `credentials`

**In plain language:** Sign-ins can be caught on their way: {examples}.

**Fix:** Serve logins over HTTPS only, with HSTS, and mark session cookies Secure and HttpOnly.

**When it can mislead:**

- Catching traffic needs a position on the network path, so the step is rated low.

### 15. Certificate users click past

`certificate-users-click-past` · Credential Access · T1557 Adversary-in-the-Middle

**Needs:** `login-surface`

**Reads:** the certs lens's `expired`, `self_issued`, `name_mismatch` (low)

**Leads to:** `credentials`

**In plain language:** Certificates that browsers warn about teach users to click past warnings: {examples}.

**Fix:** Replace the certificates listed with valid ones from a public authority.

**When it can mislead:**

- The certificate may be on an internal service users never reach.

## Outcomes

### 16. Phishing the organization's people

`phishing-the-people` · Initial Access · T1566.001 Phishing: Spearphishing Attachment; T1566.002 Phishing: Spearphishing Link; T1598 Phishing for Information

**Needs one of:** `mail-as-org`, `phishing-domain`, `trusted-name`

**Reads:** the contacts lens's `people` (high)

**Reads:** the contacts lens's `mailboxes` (low)

**Leads to:** `people`

**In plain language:** The database knows {examples} of the organization: a message or page in its name could reach them.

**Fix:** Break the step before this one (mail policy, the lookalike, the claimable name), and train staff on the lure it allows.

**When it can mislead:**

- Known mailboxes may be role addresses that filter mail more strictly.

### 17. Data in an open bucket

`open-bucket` · Collection · T1530 Data from Cloud Storage

**Reads:** the exposure lens's `public_bucket` (high)

**Leads to:** `data`

**In plain language:** Storage buckets of the organization are publicly readable: {examples}.

**Fix:** Make the buckets listed private, and serve what must be public through a CDN.

**When it can mislead:**

- A bucket may be public on purpose, to serve a site's files.

### 18. Exposed databases

`exposed-databases` · Initial Access · T1190 Exploit Public-Facing Application

**Reads:** the exposure lens's `databases` (high)

**Reads:** the exposure lens's `file_sharing` (medium)

**Leads to:** `data`

**In plain language:** Databases or file-sharing services answer from the internet: {examples}.

**Fix:** Keep the databases listed off the internet, reachable only from the systems that use them.

**When it can mislead:**

- A service may require authentication the stored answer cannot show.

### 19. Taking over the organization's names

`taking-over-names` · Resource Development · T1584.001 Compromise Infrastructure: Domains

**Reads:** the domains lens's `unlocked_expiring` (low)

**Leads to:** `infrastructure`

**In plain language:** {examples} has no transfer lock and is about to expire: a lapse or a fraudulent transfer would hand over its names.

**Fix:** Turn on the registrar's transfer lock and renew the domain, ideally on auto-renewal.

**When it can mislead:**

- A registrar may lock transfers in ways the registration record does not show.

### 20. Foothold to systems

`foothold-to-systems` · Lateral Movement · TA0008 Lateral Movement

**Needs:** `foothold`

**Reads:** the network lens's `own_network` (medium)

**Leads to:** `infrastructure`

**In plain language:** The system is in the organization's own network ({examples}), not a hosting provider's: a foothold there is a foothold inside. Amass sees only the outside, so the path ends here.

**Fix:** Segment internet-facing systems from the internal network.

**When it can mislead:**

- The network may already be segmented; Amass cannot see inside it.

### 21. Trusted subprocessor

`trusted-subprocessor` · Initial Access · T1199 Trusted Relationship

**Reads:** the vendors lens's `declared_subprocessor` (low)

**Leads to:** `data`

**In plain language:** The organization's own pages name {examples} as processing data on its behalf: whoever breaches one of them reaches that data without touching the organization's own systems.

**Fix:** Review what data each subprocessor named is given and the assurances it gives, and end the access of one no longer used.

**When it can mislead:**

- A list names who may process the data, not what each holds now.
- The list may be out of date: a vendor named may no longer be used, or a new one not yet named.
