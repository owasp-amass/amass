# Finding an organization's other domains

Horizontal discovery adds the other registered domains of an organization
in scope, when the expansion policy lets the scope widen
(`Config.Widens`). It has two parts: collectors that ask outside sources
about the organization and store what they answer, and the scored expansion
(`engine/plugins/horizontals`, `scored.go`), which reads what is stored
about the organization through the related lens and asks the scope
to admit the candidates with strong evidence. The signals and their weights
are in [HORIZONTALS.md](HORIZONTALS.md).

No run had added a domain this way. Five faults, each silent, kept it so:
the collectors' lookups failed without a word and were marked as done, the
certificates the certificate search did get were refused by the database,
the expansion ran once for each organization before any collector had
answered, it said nothing of the candidates it did not add, and a run
within a day of an earlier one never got the organization at all (below).
This page describes what replaced them.

## The organization has to reach the session

The expansion starts from an organization in scope, and the organization
comes from the target's registration: the WHOIS handler
(`engine/plugins/whois/fqdn_lookup.go`) stores the record, the record's
handler stores its contacts and their organization, and Horizontals admits
the registrant. Within the TTL of a stored record a session reads it from
the database instead of asking again (`lookup`). That read accepted only a
record tagged with the handler's source, and storing a record never tagged
it, so within the TTL (a day, by default) no record was read: the
registration, the registrant organization and everything that follows from
it were missing from every run after the first. `store` now tags the
record, and `lookup` follows the name's `registration` edge that WHOIS
sourced, so a record stored before the fix is read too.

## The collectors

Each collector logs every lookup: what it asked about, and what the answer
held or why there was none. A lookup that failed is not marked as done
(`support.MarkAssetMonitored`), so a later session asks again. Before, any
outcome marked it, and a failure was not asked about again until the
transformation's TTL had passed.

Within the same session nothing asks again by itself, because the
dispatcher gives a handler each asset once. So a collector whose lookup
failed queues its handler to run again for the asset
(`support.RetryHandler`, `retry.go`): after two minutes, then five, then
fifteen, three retries in all for a plugin and an asset, each logged as
`failed lookup will be tried again` (`asset`, `type`, `in`, `retry`). The
wait and the retry are the session's background work
(`support.BackgroundLane`), so a run does not end before a retry that is
due, unless its other work has been done for longer than the background
hold (`options.background_hold`); a retry dropped for that reason is logged
as `lookup retry skipped: the run's other work is done`. The certificate
search, both Wikidata handlers and Microsoft-Identity do this. A retry
that answers stores what it got and tells Horizontals like any other
answer. The first live run that had the collector triggers lost its
certificate search to one 502 from crt.sh a minute in, which is what this
is for.

| Plugin | Asks | Logs |
|:--|:--|:--|
| `crt.sh-Organization` | the unexpired certificates whose subject organization is the organization's name | `organization certificate search answered` (`certificates`, `names`, `stored`) or `organization certificate search failed` (`error`) |
| `Wikidata`, organization handler | the official websites of the entity named as the organization | `official website search answered` (`websites`) or `official website search failed` (`error`) |
| `Wikidata`, domain handler | the entity whose official website is the domain | `organization identified from official website`, `official website lookup named no single organization` (`entities`) or `official website lookup failed` (`error`) |

Microsoft-Identity asks Microsoft for a domain's tenant and its sign-in
realm. A lookup Microsoft does not answer (the request fails, or the
status is 429 or 5xx) is logged as `Entra tenant lookup failed` or
`sign-in realm lookup failed` with the `error`, and the domain is not
marked as asked, so it is asked about again. Any other status is an
answer: Microsoft answers 400 for a domain with no tenant.

Why each one had nothing to store:

- The certificate search runs over every certificate crt.sh holds and can
  take minutes to answer. It was sent with the session's general client,
  which waits 15 seconds for an answer to begin and one minute for all of
  it, so most searches ended before an answer came. It now uses the client
  for slow answers (`support.BulkClient`: three minutes to begin, four in
  all), which the archive and bulk downloads already used.
- An answer that did come was not stored. The Asset Database refuses a
  certificate without a version, crt.sh does not give one, and the refusal
  was dropped without a word, so no certificate of this collector was ever
  kept. Each entry is now stored as a version 3 certificate (what publicly
  trusted authorities issue) with its serial number in decimal, as
  certificates read from hosts have it, its issuer's common name and its
  dates (`crtOrgEntry.certificate`). A write that fails is counted and
  logged (`support.WriteFailed`), and `stored` in the log line says how
  many certificates were kept.
- Wikimedia's User-Agent policy asks a script to name itself and say where
  its authors can be reached, and limits a client that does not, or that
  sends a browser's name, to very few requests. The plugin sent the browser
  User-Agent every Amass request carries, and every query was answered 429.
  Its requests now carry `OWASP-Amass/<version>` and the project's address
  (`agent`, `wikidata.go`). The log lines above show whether a run's
  queries are still refused.
- Microsoft-Identity asked Exchange Online's GetFederationInformation for
  the other domains of a domain's tenant. Until 2025 the answer held every
  domain of the tenant; since then it holds the asked domain alone
  (Microsoft 365 message center MC1081538), for everyone who asks. The
  lookup and the `federated-sibling` signal that read its answers are
  removed. Two domains on one tenant are still tied when both are asked
  about and resolve to the same tenant (`shared-identity-tenant`).

### A target whose registrant is hidden

A target registered behind a privacy service names no organization in its
registration, so nothing in scope is an organization and the expansion
never starts: a run of owasp.org (12-06) weighed no candidate, though
owasp.org's DMARC record sends its reports to another domain. The Wikidata
collector still finds the entity whose official website the target is and
stores it as an organization with that website (`StoreDomainIdentity`,
Organization --website--> URL --domain--> FQDN).

Horizontals now takes such an organization as the expansion's anchor
(`websiteAnchor` and `expandFromWebsite`, in
`engine/plugins/horizontals/anchor.go`): when an organization outside the scope has an official website whose host
is in scope, its organization handler and the collectors' triggers
(`evidenceStored`) run the domain pass for it, and the run logs
`organization anchored by its official website` (`org`, `website`) once a
session. The organization does not join the scope, and its netblocks and
autonomous systems are not weighed. Each candidate still needs its own
evidence, measured against the domains in scope
(`FindRelatedDomainsAnchored`), and the admission rule decides as for any
other organization. A privacy service is never an anchor.

## When the scored expansion runs

The expansion is called from the handlers that see something naming an
organization in scope: the organization itself, a certificate whose subject
is the organization, a registration record whose registrant is, and a
street address of it. It was gated by a marker on the organization
(`support.AssetMonitoredWithinTTL`), which let it run once for each TTL
window: with the default TTL, once a day, in whichever session came first.
That one run was the organization's own event, and the organization handler
(position 10) comes before the collectors (positions 49 and 50), so it
scored the organization before anything had been asked about it.

`evaluate` (`reeval.go`) paces each pass (domains; netblocks and autonomous
systems) for each organization in each session instead:

- The first call runs at once, in the handler.
- A call while the pass is running, or within `defaultEvalGap` (two
  minutes) of its last run, schedules one more run for when the gap has
  passed. However many calls arrive in between, one run follows.
- A collector that asked an outside source about an organization and
  stored something calls `support.OrgEvidenceStored(sess, org)` when it is
  done, and Horizontals, which listens (`support.OnOrgEvidence`,
  `evidenceStored`), scores the organization as if something naming it had
  come by: at once when the gap has passed, otherwise once the gap has.
  What a collector is answered is stored without an event of its own, so
  nothing else would score it when it arrives. The call is made by every
  plugin with an organization handler (the certificate search, Wikidata,
  GLEIF, Aviato, EDGAR, ProPublica, OpenStreetMap, TED, USAspending, the US
  grant sources and the open-contracting publishers) and by Wikidata's
  domain handler when it names the organization a domain belongs to. Only
  an organization in scope that is not a privacy proxy is scored, as in the
  organization's own handler. The collector does not wait: each listener
  runs in a goroutine of its own.
- The scheduled runs follow `defaultReevals`: 5 minutes after the pass's
  first run, 15 minutes after that, then every 45 minutes for as long as
  the session runs (`runTimed`). These runs are for what no collector
  announces and no event names: the names DNS gives for the organization's
  addresses, fingerprints, mail and name server records. They keep their
  own time. Before 2026-12-03 the next one was set up after any run that
  found none pending, and a run an event asked for inside the gap replaced
  the pending one, so a few events early in a session used up the 5- and
  15-minute waits: a live run scored nothing in its last 22 minutes, with
  a strong signal stored for a candidate 26 minutes before it ended.
- When the registration record of a candidate being examined comes by,
  the organization it is examined for is scored (`scoreExamined`,
  `examine.go`; the record handler calls it before it looks for a
  registrant), since the registry has just answered.
- When a session has nothing left but background work, each pass runs a
  last time, whatever the gap (`watchDrain`, `lastPass`). The watcher
  counts as background work, so the session is not finished first; it
  looks every 5 seconds and waits for two quiet looks, as the sweep's
  watcher does (`support.SessionDrained`). When the last pass admitted
  something, the watcher waits for that work and scores again, and ends
  when a pass queued nothing. The log says `horizontal correlation scored
  a last time`. This adds about 20 seconds to the end of a session.
- A session that ended is not scored, and its state is dropped with it.

No marker is written to the database, so every session scores its
organizations itself.

## What the scored expansion logs

For each organization and pass, with `horizontal correlation` for domains
and `infrastructure correlation` for netblocks and autonomous systems:

| Line | When | Attributes |
|:--|:--|:--|
| `... evaluated` | after a run whose counts differ from the run before | `org`, `candidates`, `strong` (enough evidence to add), `added`, `in_scope` (in scope already, whatever the evidence says now: an admitted domain counts as the organization's own, so a signal that names other domains stops naming it), `for_review` (not in scope, waits for a person) |
| `... widened scope` | a candidate was added | the candidate, `org`, `confidence`, `signals`; `decided_by` when a model or a reviewer's approval added it |
| `... rejected` | a model rejected a candidate | the candidate, `org`, `confidence` or `probability`, `reason`, `decided_by` |
| `... did not add a candidate` | a candidate with strong evidence was not added | the candidate, `org`, `confidence`, `reason`: `declined in review`, or who decided and why, such as `evidence: confidence 70 is below the policy's 80` |
| `... left a candidate for review` | the admission rule leaves a candidate for a person | the candidate, `org`, `confidence`, `signals`, `recorded` |
| `horizontal correlation examines a candidate` | a domain left for review was marked for its examination | `domain`, `org` |
| `horizontal correlation stopped examining a candidate` | a person, the classifier or the model rejected a candidate being examined | `domain`, `org` |

A line about a candidate is logged once: a later run that concludes the
same of it says nothing. `recorded=false` means the session has no review
journal (automatic attribution is off), so the candidate is in no review
queue and the log line is the only record of it.

A candidate can be a domain whose own name was never stored, as when a
certificate of the organization is for `www` under a domain not seen
before. The scope admits stored assets, so `admitCandidate` stores the
domain's name first. Before, such a candidate was dropped without a word.

## The admission rule

Which candidates are added without a person is decided by who is
speaking, not by how much is said (`internal/voices`, `voices.Decide`).
Each signal's `asserted_by` names the party, and a candidate's signals are
its voices (`lens.HorizontalVoices`):

- **Alone.** A strong signal asserted by an `authority` (a certificate
  authority put the organization in the certificate, an identity provider
  verified the domain in the tenant) or `mutual` (the organization's
  reverse DNS names a host that points back) is enough by itself.
- **Together.** Any other strong signal needs a second party: one more
  signal, strong or supporting, asserted by someone else. The candidate's
  delegation to the organization's name server with the organization's
  reverse DNS; the official website a public source names with a link
  from the organization's own homepage.
- **Review.** Everything else: no strong signal, or one party's word,
  however many signals carry it. A registrant types the registration, a
  zone's owner writes its records, and anyone can edit a public knowledge
  base or open a profile on a platform. A `public` source is no second
  party to the `candidate` (`voices.seconds`): whoever writes the
  candidate's records can write to it too, so a registrant's text with
  the official website a public source names waits, and so does that
  website with the candidate's own favicon. A candidate with a negative
  signal always waits.

A strong signal that rests on what an assistant contributed is a voice,
and never the strong one. A person's approval admits whatever the voices
say.

An applied scope expansion is the organization's domain to the lenses as
well: the MCP server and `amass lens` read the review journal's applied
expansions (`review.Journal.AdmittedDomains`, `lens.WithAdmitted`), and a
lens's footprint walk starts from each admitted domain beside the
organization. Nothing in the database ties the domain to the organization,
so a retraction takes effect at once. Without a journal, the lenses see
only what the database records.

The rule decides who may add a candidate; the confidence it is added at
(`lens.HorizontalScore`, a noisy-OR of the signals' weights) is still held
against the expansion policy's by the scope. In that confidence the signals
that read one record are one voice, at the largest of their weights
(`observation` on a signal's use in the catalog,
`internal/lens/observation.go`): a set of MX records with a host inside
the organization's domain and a second, shared one scores 70, as
`mx-own-domain` alone does, where the two signals used to combine to 88.

| Observation | Signals |
|:--|:--|
| `mx-records` | `mx-own-domain`, `shared-mx` |
| `name-server-records` | `name-server-own-domain`, `shared-name-server`, `dns-provider-delegation-set` |
| `spf-record` | `spf-authorizes`, `spf-authorizes-exclusive` |
| `soa-record` | `soa-mailbox-own-domain`, `shared-soa-mailbox` |
| `web-page` | `shared-analytics-id`, `shared-favicon`, `shared-page-content` |
| `app-association-file` | `shared-app-association`, `shared-app-publisher`, `shared-vendor-app` |
| `ads-txt-file` | `shared-ads-seller`, `ads-owned-by` |

Whether a weight is right is checked against decisions:
`amass review precision` lists, for each related-domain and
infrastructure signal, its weight beside how people decided the scope
expansions it stood behind (`review.ScopeSignalPrecisions`). Only a
person's decision counts there, since a rule that admits on a signal would
otherwise vouch for it; a person's retraction of an automatic admission
counts against every signal the admission rested on. A retraction is
written with the evidence of what it takes back
(`ScopeExpansion.Retracted`); for one written before that, which names
only the expansion, the journal reader keeps the evidence of the record
before it (`keepsEvidence` in `internal/review/scope.go`).

Each of these groups is one party's word, so the admission rule never
counted them as two parties. A second party's confirmation
(`zone-on-own-name-server`, `dmarc-reports-accepted`,
`host-in-own-network`) is another record and stays its own observation.

The rule is applied twice, by the same function:

- `lens.HorizontalAdmission` gives each candidate of the report its
  verdict (`HorizontalDomain.Admission`, `AdmissionReason`), which
  `HorizontalExpansion` partitions on and `amass lens related`
  prints under each domain: `enough alone`, `enough together` or
  `waits for review`, with the reason.
- The scope's evidence rule (`Scope.evidenceVerdict`) weighs the strong
  evidence of a request by its `AdmissionEvidence.AssertedBy`, so
  anything that asks the scope to admit a domain is held to the rule.
  Horizontals sends each signal at its catalog strength with its speaker
  (`domainEvidence`, `horizontals/evidence.go`). Strong evidence that
  names nobody is a rule or a decision, as before: a person's approval,
  the trained model's answer, the engine's rules for organizations,
  street addresses, netblocks and autonomous systems. Those are admitted
  as they were; the rule covers domains.

The Horizontals FQDN handler admitted a name directly when its
registration or a certificate tied it to something in scope
(`admitAssociated`). For a name, each association now says who is
speaking (`associationVoice`): a certificate is an authority's word and
still admits; a registration is the name's own, and by itself is left to
the scored expansion, which weighs it with everything else.

### Evidence that goes stale

A stored relationship keeps the time it was last seen, and so does the
asset it leaves (its source). In a database kept between runs, a record
that has gone from the world stays stored: the source is seen again on
later runs and the relationship is not. `stalenessJudge`
(`internal/lens/staleness.go`) reads that: a relationship is stale when
its source's last sighting is more than the signal's window after its own.
The test is against the source, not against today, so a database nobody
refreshed does not turn stale as a whole.

- A signal's evidence is stale when every way it holds (each a witness
  chain) has a stale relationship in it. Only strong signals are judged,
  and only those with a window.
- The window is `stale_after_days` on the signal's use in
  `internal/semantics/signals.json`: 60 days for what a run reads from DNS
  and web pages, 180 for registries and public sources, none for
  certificates (dated, signed documents), documents, name comparisons and
  negative signals. It has to be longer than the time between two
  collections of the relationship: a name is seen again in a certificate
  while its DNS answer is not read again yet.
- A stale strong signal counts as supporting, exactly as one that rests on
  a contribution does: `HorizontalDomain.StaleSignals` beside
  `ContributedSignals`, and `HorizontalDomain.Lowered()` is what the
  score, the admission rule and the plugin's evidence
  (`horizontals/evidence.go`) lower. It is still a voice, so it can still
  be the second party for another party's strong signal (Jeff's decision
  of 12-05: only strong is lowered). A supporting signal is not judged.
- A relationship one of whose sources starts with `amass-ai`
  (`graph.IsInferenceSource`: an ownership attribution or a person
  recorded, a contribution) is never stale: no collector sees it again. A
  relationship with no time, or whose source has none, is not stale
  either.
- `options.evidence_age` reaches the judge through the graph
  (`graph.EvidenceAgePolicy`, implemented by the oamrepo adapter from
  `config.EvidenceAging`): `apply: false` turns the test off, `scale`
  multiplies every window, `days` sets a signal's window by ID (0 = never
  stale; the IDs are checked against the catalog when the configuration
  loads).
- Shown: `stale_signals` in the lens JSON and a `stale evidence, counted
  as supporting` line in its text; `stale` on a gap signal.
- With a database wiped before each run nothing is older than the run, so
  this shows in fixtures (`internal/lens/staleness_test.go`) and on a kept
  database only.

### The organization's own domains

The signals about the organization's own name servers, mail hosts,
mailboxes and pages need to know which domains are its own. The lens
used to take every domain whose registration names the organization,
which is the registrant's word alone. A caller that knows better now
says so (`FindRelatedDomainsAnchored`, `namedAnchors`,
`internal/lens/related_anchors.go`):

- The engine passes the domains in the session's scope
  (`sess.Scope().Domains()`), which grow as domains are admitted. A domain
  whose registration names the organization and that is not in scope is
  a candidate, with `shared-registrant-org` as its own word.
- `amass lens related -d` takes the named domains as the
  organization's own and leaves them out of the list. Without `-d` the
  lens falls back to the registrations that name the organization
  (`registrantAnchors`), and the report says which domains it took
  (`RelatedDomainsReport.OwnDomains`). When no registration names the
  organization (a hidden registrant), it takes its official websites'
  domains (`websiteDomains`, `OwnFromWebsite`), as the engine anchors on
  them. The correlation view (`visualize`, view `correlation`) then draws
  that domain in scope, not as a candidate, and a domain subject finds its
  organization the same way (`lens.WebsiteOrganizations`). The family lens
  ties that organization to the domain too ("publishes ... as its official
  website").

A named domain's FQDN asset is looked up by name
(`graph.AssetResolver`), and its registration records are read from it.

## One-sided evidence and the models

A candidate the rule leaves for review goes to the horizontal
classifier and then to the main model (`decideOpenCandidate`). Each
signal's `asserted_by` says who is speaking, and neither model admits a
candidate that one party alone vouches for (`lens.OneSidedEvidence`,
`voices.OneParty`): every signal asserted by the candidate, or every one
by the subject, or every one by a public source, or the candidate and a
public source between them. An asset can say anything about itself, so
can the organization about a domain it does not run, and anyone can edit
a public knowledge base.

- The classifier's admission is skipped for such a candidate; its
  rejection still stands.
- The request to the scope carries `AdmissionRequest.OneSided`. A
  decider's admission of it is turned into advice (`advised`,
  `engine/sessions/scope/admission.go`): the outcome is a rejection whose
  conclusion is the decider's own answer, so the journal shows what the
  model would have done, and the candidate is left for review and
  examined. A decider's rejection is unchanged.
- The scope decides an asset again only on new evidence, so a candidate
  is offered to the model again when the other side speaks: the
  organization's reverse DNS names a host, and the examination then finds
  the host resolving into the organization's network.
- A model's or classifier's rejection stands in a later pass of the same
  or another run: a candidate found again on no new signal is not left
  for review again (`Journal.ModelRejectedScopeExpansions`,
  `ScopeExpansion.Covers`), and the log says `did not add a candidate`,
  `rejected by <model>; a person can still approve it`. Before this, a
  late pass in one owasp.org run recorded three domains the model had
  rejected as pending again, and the review list showed them as open.
  A candidate that gains a signal is weighed again, and a person can
  approve a rejected one or retract the rejection to hold it for review.
- The main model takes a request whose evidence includes a strong signal
  only when the evidence is one party's word (`AdmissionModel.Decide`);
  any other strong evidence is the rule's. For a candidate with a strong
  signal the model's rejection is advice as well, whatever its
  confidence: such a candidate waits for a person, and stays examined.

A signal asserted by an authority or by both sides makes the evidence not
one-sided, as do signals from two parties.

## Redirects

A redirect is stored as `Service --redirects_to--> URL` by the HTTP probe
and as `URL --redirects_to--> URL` by the crawler, the target URL joined to
its host (`URL --domain--> FQDN`). `redirectPivot`
(`internal/lens/related_domains_redirects.go`) reads them from each of the
organization's own hosts, both ways:

- `web-redirect-to-organization` (strong, 0.70, asserted by the candidate):
  a service or crawled page on another registered domain redirects to a
  page of one of the organization's hosts. Organizations point the domains
  they hold (typo, campaign, brand and legacy domains) at their main site.
  It is the candidate's word, so it widens scope only with a second party's
  evidence, and a look-alike name counts against it: a squatter can forward
  a look-alike to the real site.
- `organization-redirects-to` (supporting, 0.45, asserted by the
  organization): one of the organization's hosts moved its whole site to
  another registered domain: its home page (the web service's answer, or a
  crawled page with no path) redirects to that domain's apex or www home
  page (`siteMoved`). It never widens scope alone. As first built it counted
  any outbound redirect, and in the first live run all 14 domains it raised
  were SaaS vendors: a vanity host redirecting to the organization's tenant
  at a vendor (a name under the vendor's domain) and deep links into
  vendors' applications. Neither is a site that moved, so neither counts.

A host that redirects to, or is redirected to from, more than 10 registered
domains (the signals' hub limit) is a shortener, an aggregator or a shared
service and is skipped; a shared platform's host (`SharedPlatformHost`) and
an identity provider's (`identity_providers.json`) are never read, nor a
host that is an alias into another registered domain. At most 200 pages of
a host are read (`redirectPages`). Only hosts that were probed or crawled
have stored redirects, so the redirect-in signal is seen for a domain whose
site Amass read: a host that resolves into the organization's network, or
one already in the footprint of another session.

## A name that imitates the organization's

One related-domain signal counts against a candidate (`lookalike-name`,
strength `negative`; `impersonationGuard`,
`internal/lens/lookalike_guard.go`). It is added, after every other signal
has named its candidates, to a candidate whose name is one typing mistake
from one of the organization's registered domains under the same suffix
(`lookalike.Rules.Typos`), when every signal it has is asserted by the
candidate. Whoever registered such a domain chose its name and can copy
the organization's pages and point records at it, so its own records,
however strong the catalog rates them, do not show ownership.

- `HorizontalScore` lowers the confidence by the signal's weight (half),
  and the admission rule never admits a candidate with a negative
  signal, so `HorizontalExpansion` leaves the candidate for review.
- Its evidence is one-sided by construction, so neither model admits it
  (above). The reason, "possible impersonation", is among the candidate's
  signals in the lens output and in the review journal.
- It is still examined, for what its registration and addresses show the
  person who decides.
- The same label under another suffix is not a typo, and a signal
  asserted by the organization, an authority, a public source or both
  sides clears the candidate.
- A lookalike that copies the organization's site is reported as a
  likely clone only when nothing ties it to the organization. One that a
  domain in scope sends its DMARC reports to (`reports_to`) is
  likely the organization's own: the run logs `lookalike domain shares the
  organization's site and receives its DMARC reports`
  (`dmarc_reports_from`; `reportsFromScope`,
  `engine/plugins/lookalike/pages.go`), and the lookalikes lens lists it
  under `own_mail_reports`, not as a clone.
- One of the organization's own domains is not a candidate. In a
  session those are the domains in scope, so a typo whose registration
  names the organization is held back like any other: the registration
  is its own word. Without named domains (the lens command with no `-d`)
  a registration that names the organization still makes a domain the
  organization's own.

## Examining a candidate left for review

A candidate with supporting evidence only used to stay as it was found.
The expansion policy's gate (`registry.reachAllows`) keeps every handler
off an asset outside the footprint, so nothing looked up the candidate's
registration or resolved its name, and each later pass scored the same
evidence again.

`forReview` (`scored.go`) now has the scope examine the candidate
(`Scope.Examine`, `engine/sessions/scope/examined.go`). The candidate's
registered domain is marked, and the candidate stands as
`et.StandingExamined`. So do the names at or under the domain and the
domain's registration record, and what hangs off the record takes that
standing by the rules of `standing.json`. Examined is not in the footprint
(`scope.InFootprint`), and ranks between pending and rejected when an
asset takes the best standing of several. The scope queues the
candidate's name on the backlog, with up to 100 names under the domain
that the gate had held.

The gate lets a handler run on an examined asset only when the handler is
marked `Examines` (`et.Handler`): it learns about the asset and sends the
asset nothing. Seven handlers are marked:

| Handlers | They ask |
|:--|:--|
| RDAP domain and domain record | the registry's RDAP server, for the registration and its contacts |
| WHOIS domain lookup and domain record | the registry's WHOIS server, for the same |
| DNS CNAME and IP | a resolver, for the name's alias and its addresses |
| Horizontals registration record (domain records) | the database, for the registrant the two above stored |

Every other handler is held as before: the subdomain, apex, TXT and
reverse handlers of DNS, the collectors, the crawler and every probe (a
`Probes` handler runs only on an asset in scope or admitted by itself). A
transformation whose reach is `scope` does not run on an examined asset
either. What they store is dispatched like anything else and gated by
its own standing. An alias target outside the domain is outside the
footprint, so no handler runs on it. The candidate's addresses take the
candidate's standing unless the scope takes them in by itself, and no
handler that examines takes an address, so nothing runs on them.

The registration can admit the candidate. When its registrant contact
names the organization, `shared-registrant-org` is strong: the
candidate's own word, which admits it when another party has spoken too
(the organization's reverse DNS, a public source), at the next pass. Name
servers of the registration that are the organization's own count the
same way. The Horizontals registration-record
handler (`reg_records.go`, position 10 on the record, after the RDAP and
WHOIS handlers at position 2 have stored the contacts) starts that pass:
it runs on an examined record, finds the registrant in scope and calls
`expandRelatedDomains`. Its other rule applies to a candidate's record as
to any other: an organization or a street address on the same registrant
contact as one in scope is admitted (`shared-contact-record`).
The addresses admit nothing. When one of them is inside a netblock
registered to the organization, the candidate gets the supporting signal
`resolves-into-own-network` (below), which raises its confidence in the
review list.

Limits:

- A session examines at most 25 candidates, and queues at most 100 held
  names under one when it is marked: `options.examine.candidates` and
  `options.examine.names` (`config/examine.go`, `Config.ExamineLimits`).
  With `candidates: 0` nothing is examined.
- A job's workers share the marks. The worker that starts or ends an
  examination appends an `examine` record to the job's work topic, as it
  does for scope entries and admission decisions (`replica.go`), and the
  others apply it (`applyExamined`): their gates let the same handlers
  run, and each queues what it had held of the domain. A record older
  than the newest one known for a domain is passed over, by its journal
  sequence, so records given again change nothing.
- The examination ends when the candidate is rejected (`Scope.Unexamine`,
  called by `horizPlugin.unexamine`): by a person in review, by the
  horizontal classifier, or by the model at or above its admission
  confidence. The candidate and its registration then stand as before,
  and no handler runs on them. A candidate a person takes back for review
  is examined again, and counts toward the limit once.
- A name the blacklist keeps out is never examined.
- A redacted registration names nobody: the examination then confirms
  nothing. A registry that keeps no registrant (`.com`, `.net`) answers
  without one and links to the registrar's RDAP server, which the RDAP
  domain handler asks once (`addRegistrar`,
  `engine/plugins/api/rdap/registrar.go`): the link with the relation
  `related` and the RDAP media type, over HTTPS only, through the same
  paced client that checks certificates and refuses internal addresses.
  An answer about another domain is not used. The registrar's contacts
  are added to the registry's answer for the roles it lacks, so the
  detail handler stores them on the same record. Log lines: `registrar
  RDAP answer read` (`domain`, `server`, `contacts`), `registrar RDAP
  lookup failed`, `registrar RDAP answer was not about the domain`.
  A registrar's contact often has no `kind` in its vCard. Such a contact
  was stored with nothing read from it and no relation from its record,
  which the first live run of the follow-up showed. `contactKind`
  (`plugin.go`) now takes the organization from the card's `org`, decides
  a lone name as it decides an individual's, and links the contact to its
  record either way.

### What the organization's side confirms

Two of the candidate's own records can be confirmed by the organization's
side while the candidate is examined. Each confirmation is a strong signal
asserted by both (`mutual`, weight 0.85), so it admits the candidate
alone.

The DNS plugin's candidate handler (`dns/candidate.go`, `DNS-Candidate`,
position 6, `Examines`) runs only on the registered domain of a candidate
whose standing is examined. The handler that reads a zone in scope
(`dnsSubs`) also tries zone transfers and service names, and never runs on
a candidate. This one asks, through the session's resolvers:

- the zone's SOA record (`querySOA`: the primary server and the
  administrator's mailbox);
- its NS records and its MX records, stored as the zone's `dns_record`
  relations;
- its SPF record, with the include tree as for a zone in scope
  (`storeSPFEdges`, at most 30 included records; Jeff's choice over the
  candidate's own record alone);
- `_dmarc.<domain>`, stored with the domains its reports go to
  (`storeDMARCEdges`).

Then, for each of those name servers that is in scope, it asks the server
itself (`answersWithAuthority`: TCP port 53, no recursion, through the
active route and the probe gate) for the zone's SOA record. An answer with
the record and the authoritative flag is kept on the candidate's name as
`zone_answered_by` (`graph.ZoneAnsweredByProp`), and the log says
`name server asked about a candidate zone` with `authoritative`. Jeff's
decision of 2026-12-03: the question is asked in passive runs too, and the
user docs and the MCP plan's effects say so. It is the one packet a
passive run sends to a host of the target's.

`storeDMARCEdges` asks, for a sender outside the scope whose reports go
to a domain in scope, whether the receiver accepts them
(`confirmDMARCReports`, `dns/dmarc_accept.go`; RFC 7489 section 7.1): a
TXT record beginning `v=DMARC1` at `<sender>._report._dmarc.<receiver>`.
A made-up sender is asked for too; an answer for it is a wildcard, which
confirms nobody. An acceptance is stored as the receiver's record and, on
the candidate's name, as `dmarc_reports_accepted_by`
(`graph.DMARCAcceptedByProp`).

The lens (`confirmations`, `internal/lens/confirmations.go`) looks each
candidate's name up (`graph.AssetResolver`), reads the two properties, and
adds `zone-on-own-name-server` or `dmarc-reports-accepted` when the server
or the receiver is inside the organization's own domains and the
candidate's own record is there to witness it: its NS record to that
server, its `reports_to` relation to that domain. A property alone
confirms nothing, since a property carries no source. The confirmations
propose no domain, and run before the impersonation guard, which they
clear.

The same pass closes a gap in the mail-policy signals. The pivots for
`dmarc-reports-to` and `spf-authorizes` start from the organization's
apex names, so a reference to a name below one (`include:_spf.example.com`,
a report address at `mail.example.com`), which is what most records hold,
was never seen. `confirmations` returns the names inside the
organization's domains that each candidate's own SPF and DMARC relations
lead to (`namesBelow`), and `policyReferencePivot` runs once more from
those, with the same hub, provider and exclusive-sender guards, adding
only to domains that are candidates already (`found`).

When the handler is done it says so (`support.CandidateEvidenceStored`),
and Horizontals, which listens (`support.OnCandidateEvidence`,
`scoreCandidate`), scores the organization the candidate is examined for:
at once when the gap since that organization's last run has passed, and
otherwise when it has. A confirmation therefore admits the candidate
within the gap (two minutes), not at the next scheduled run. The
registration record's arrival goes through the same function
(`scoreExamined`).

## Privacy services

A registration privacy or proxy service is the registrant of record for
thousands of unrelated domains. One in scope as an organization would give
every stranger's domain a strong registrant match, and the collectors
would ask their sources about the service by name. Three things keep it
out.

- Recognition is data: `internal/semantics/privacy_services.json`, read by
  `internal/registrant` (`DetectRegistrantPlaceholder`,
  `IsPrivacyProxyName`). A value is a privacy service or a redaction when
  it contains one of `redactions` (the wording registries put in place of
  a registrant) or `services` (service names, written without a legal
  form, since stored organization names have none), or when the pair rule
  matches: a word that starts with a `pair.first` stem (privacy, proxy,
  whois) and another word that starts with a different `pair.second` stem
  (protect, guard, proxy, service), or the rest of the same word holding
  one, as in "whoisguard". `exceptions` are real organizations the lists
  or the rule would match; a value that contains one is never a privacy
  service. Add values to the file, not to Go code. The broader patterns
  and the email and phone heuristics are still in `privacy.go`, compiled
  once.
- Nothing on a contact record that names a privacy service is admitted or
  anchors anything. `getContactRecordOrganizations` returns
  `errPrivacyContact` for such a record, and
  `lookupContactRecordOrgsAndStreetAddresses` then returns no
  organizations and no street addresses: the address is the service's, as
  the organization is. That holds for a second organization on the same
  record too, and for a record that names the service only as its person
  (`privacyPerson`, one more read of the record's `person` relations; the
  helpers are in `horizontals/privacy.go`). The contact is still stored
  (RDAP stores it in full; WHOIS drops a contact with a placeholder field,
  as before), so a report can say which service stands in for the
  registrant.
- The scope refuses one whichever path asks. `Scope.Admit` rejects an
  `Organization` whose name or legal name is recognized, as the policy
  (`decided_by` `policy`), before any decider is asked, and logs
  `privacy service kept out of scope` with the organization and what
  reached it.
  Two things are not refused: an organization the run's own scope names
  (matching comes first), and a request that carries a person's approval
  (`et.SignalReviewApproved`).

The first live run that read a registrar's contacts showed why: the
registrant of a newly admitted domain was a privacy service the token
list of the time did not know, the shared-contact rule admitted it and its
street address, and three collectors asked about it before the run was
stopped. Nothing had been admitted on its account.

Not covered: a name the name-kind decision kept as uncertain, neither a
person nor an organization, is not read.

## The organization's own network and zones

An organization that renamed itself, or runs a second name, often has no
certificate or registration that ties the two domains. What ties them is
in its own DNS: hosts of both names in one network, and one zone edited on
a server of the other. Four related-domain signals read that
(`internal/lens/reverse_dns_pivot.go`):

| Signal | Strength | Reads |
|:--|:--|:--|
| `reverse-dns-own-network` | supporting | a PTR record of an address in a netblock registered to the organization names a host of the domain |
| `host-in-own-network` | strong | the same, and the host's own address record points back at that address |
| `soa-primary-server` | supporting | the SOA of one of the organization's zones names a primary server under the domain |
| `resolves-into-own-network` | supporting | the domain's own name, or a stored host under it, has an address record to an address in a netblock registered to the organization |

Who says so decides the strength. A PTR record in the reverse zone of the
organization's netblock, and the SOA of its zone, are the organization's
own statements: supporting, since nobody who controls the other domain has
agreed. The host's address record is the statement of whoever runs that
domain's zone. When it points back at the address the PTR record is for
(forward-confirmed reverse DNS), both sides have said the same thing, and
the domain is added.

An address record alone is the other domain's statement only, and a name
can be pointed at any address, so `resolves-into-own-network` only
corroborates (`corroborateResolving`). It runs after every other signal
and is added to a domain one of them found: it proposes no domain. It is
not added to a domain that has `host-in-own-network`, which counts the
same record. Both it and `reverse-dns-own-network` are supporting, and
`HorizontalExpansion` expands on a strong signal only, so the two together
leave a domain for review at a higher confidence (65 against 50). The
records it reads come from the examination of the candidates left for
review, and from any name the engine resolved. A netblock that more
registered domains resolve into than the signal's hub limit hosts other
parties' sites, and corroborates none (`netblock address records` in the
report's hub skips). The lens reads the netblock's addresses once for both
pivots, and the address records that arrive at them in one more batched
read.

Which addresses a netblock holds is decided by its range, not only by its
`contains` edges (`netblockAddresses`, `netblock_addresses.go`). The engine
links an address to its netblock when it works on the address, and it does
not work on one outside the scope: the address a candidate resolves to
when the organization's netblock is registered to it but not in scope. So
the lens also asks the graph for the addresses stored inside the
netblock's CIDR (`graph.RangeReader`, asset-db's `IPRangeReader`) and
uses both sets, for the reverse DNS signals as well. One range read
returns at most 1,000 addresses; a range that holds more is read again by
halves, in at most 64 reads for a netblock (`rangeMaxReads`), and a
netblock too full for that is read in part. A graph that cannot search by
range gives the linked addresses alone. The witness has the `contains`
edge when there is one.

The address record has to be collected first, and the expansion policy
keeps the engine from resolving names outside the scope. So the reverse
handler of the DNS plugin completes its own lookup
(`confirmForward`, `engine/plugins/dns/forward.go`): for an address in
scope whose PTR record names a host outside the scope, it asks for that
host's address record and stores it only when it points back at the
address. It asks about at most five hosts of one registered domain in a
session (`maxForwardChecks`), does not ask again once the record is
stored, and does not ask a name no registry holds (`host.corp`, a bare
internal label: `amassdns.RegistrableDomain` gives ""). The PTR record
named the host, so it is not a guess, and a wildcard in its zone answers
for it as any other record would (`support.PerformQueryNoWildcard`). Every
check that is made logs how it ended: `reverse DNS confirmed by the name's
address record`, or `reverse DNS not confirmed by the name's address
record` with a `reason` (the lookup of the name's address failed, with the
`error`; the name's address is another one, with the `addresses`; the
record could not be stored). The first name the limit refuses logs
`reverse DNS forward checks reached the limit for a domain`, once for the
domain. Nothing else about the outside name is collected until the scope
admits its domain.

Guards: only netblocks whose registration names the organization are read,
never ones it only announces; a name in the reverse zone that no registry
holds is not a domain, so it is neither a candidate nor counted toward the
limit that follows (a reverse zone is its holder's free text, and an
internal network's names are common in it); a netblock whose reverse DNS
names more than ten registered domains is an access or hosting provider's
and is skipped (it is listed with the lens's other skipped hubs); a managed-DNS
provider's primary server, a zone with its DNS host's default mailbox, and
a primary server named by more than ten registered domains give nothing.
The lens reads a netblock's linked addresses, reverse names, PTR records
and address records in four batched reads (`graph.StepsFrom`), whatever
the number of addresses stored, and the addresses in its range in one read
for each 1,000 or so.

## Reading the candidates

`amass lens related -org <name>` prints what the expansion scores:
every domain the stored evidence ties to the organization. That includes
the domains a run was given, since the same evidence ties them to it, and
the database does not record what a run had in scope. `-d` names the
domains the reader has in scope already, separated by commas; the lens
leaves those out and lists them on a last line
(`RelatedDomainsReport.Without`). The engine does not use it: it asks the
session's scope about each candidate.

A candidate is a name a registry holds. The signals take the registered
domain of a host name by its labels (`graph.RegisteredDomain`, which has
no public suffix list), so the one place every signal adds a candidate
(`add` in `FindRelatedDomains`) drops a name `amassdns.RegistrableDomain`
does not accept: one that does not end in a public suffix ICANN manages
(`acme.local`, `studio.acme-internal`), or that is a public suffix itself.
Such names reach the graph from reverse zones and certificates like any
other name.
