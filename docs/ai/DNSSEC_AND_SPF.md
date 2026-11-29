# DNSSEC delegation and the SPF include tree

Both are collected by the DNS plugin's subdomain handler for each zone apex
(`engine/plugins/dns`, `dnsSubs.query`), beside the CAA, SOA and policy
names, and stored as they were found.

## DNSSEC (`dnssec.go`)

- `queryDS` asks for the apex's DS records (`support.PerformQueryNoWildcard`,
  answered from the parent zone). Each is a `dns_record` property on the apex
  (RR type 43, data `<key tag> <algorithm> <digest type> <DIGEST>`,
  `dsData`), written through `storeRecordProperty` (`records.go`, shared with
  the TXT and CAA handlers).
- The apex also gets the simple property `dnssec_delegation`: `signed` when
  DS records came back, `unsigned` when the parent answered that there are
  none (NXDOMAIN or no records). A failed query stores nothing.
- DNSKEY is not asked for: our queries send no EDNS, so a key set can be
  truncated, and a validating resolver answers a broken zone with SERVFAIL,
  which cannot be told from a failure.

**Lens (`internal/lens/domains_dnssec.go`):** `readApexDNS` reads the apex's
evidence once (zone transfer servers, DS records via `graph.RecordValues`,
and the most recently seen `dnssec_delegation` via `latestPropertyValue`).
What DNS answered overrides the registration record's `dnssec` field.
`dnssecFindings` reports `unsigned`, and for a signed domain
`weak_dnssec_algorithm` / `weak_ds_digest` when every stored DS record uses an
algorithm or digest type listed in `domains.json` `dnssec` (RFC 8624
section 3). Old records stay stored after a rollover, so one sound record
clears the finding.

## SPF include tree (`mailpolicy.go`, `spf_tree.go`)

- `storeSPFEdges` reads the apex's TXT records and walks each SPF record
  with `spfWalk.record`: a `spf_authorizes` edge to each address range
  (`storeSPFRange`) and each include/redirect domain (`storeMailPolicyEdge`).
- Each included domain the plugin has not read within the TTL (FQDN → FQDN)
  is asked for its TXT records (`spfWalk.include`); its SPF record is stored
  on it as a TXT `dns_record` property and walked the same way, up to depth
  `spfTreeMaxDepth` (10) and `spfTreeMaxNodes` (30) names per apex. A loop or
  self-reference stops. A provider's records are shared by many domains, so
  their part of the tree is read once per TTL.
- The related-domain SPF pivot (`policyReferencePivot`) reads only edges
  into the organization's own apexes, so nested edges count only when a
  record in some domain's tree names one of those apexes, which is real
  evidence, under the same hub limit.

**Lens (`internal/lens/email_spf.go`):** `spfTreeLookups` counts the
DNS-lookup terms (`spfLookupCount`) of the apex record and, through
`spfTargets`, of each stored included SPF record, reading each name once.
An included record that is not stored adds only the term naming it, so the
count never exceeds a receiver's. `MailDomain.SPFLookups` holds the total;
`spf_too_many_lookups` fires above 10 (RFC 7208 section 4.6.4).
