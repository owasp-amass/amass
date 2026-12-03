# Finding an organization's other domains

Horizontal discovery adds the other registered domains of an organization
in scope, when the expansion policy lets the scope widen
(`Config.Widens`). It has two parts: collectors that ask outside sources
about the organization and store what they answer, and the scored expansion
(`engine/plugins/horizontals`, `scored.go`), which reads what is stored
about the organization through the related-domains lens and asks the scope
to admit the candidates with strong evidence. The signals and their weights
are in [HORIZONTALS.md](HORIZONTALS.md).

No run had added a domain this way. Four faults, each silent, kept it so:
the collectors' lookups failed without a word and were marked as done, the
certificates the certificate search did get were refused by the database,
the expansion ran once for each organization before any collector had
answered, and it said nothing of the candidates it did not add. This page
describes what replaced them.

## The collectors

Each collector logs every lookup: what it asked about, and what the answer
held or why there was none. A lookup that failed is not marked as done
(`support.MarkAssetMonitored`), so the organization or domain is asked about
again the next time it comes by, in this session or a later one. Before,
any outcome marked it, and a failure was not asked about again until the
transformation's TTL had passed.

| Plugin | Asks | Logs |
|:--|:--|:--|
| `crt.sh-Organization` | the unexpired certificates whose subject organization is the organization's name | `organization certificate search answered` (`certificates`, `names`, `stored`) or `organization certificate search failed` (`error`) |
| `Wikidata`, organization handler | the official websites of the entity named as the organization | `official website search answered` (`websites`) or `official website search failed` (`error`) |
| `Wikidata`, domain handler | the entity whose official website is the domain | `organization identified from official website`, `official website lookup named no single organization` (`entities`) or `official website lookup failed` (`error`) |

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
  about and resolve to the same tenant (`shared-identity-tenant`). The
  `federated_with` relation stays in the model for what older runs stored.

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
- After each run, one of `defaultReevals` is scheduled (5, 15 and 45
  minutes after the run before it), three in all. Certificates the
  certificate search stores and websites Wikidata names are stored without
  an event of their own, so nothing else would score them.
- A session that ended is not scored, and its state is dropped with it.

No marker is written to the database, so every session scores its
organizations itself.

## What the scored expansion logs

For each organization and pass, with `horizontal correlation` for domains
and `infrastructure correlation` for netblocks and autonomous systems:

| Line | When | Attributes |
|:--|:--|:--|
| `... evaluated` | after a run whose counts differ from the run before | `org`, `candidates`, `strong` (enough evidence to add), `added`, `in_scope` (strong and in scope already), `for_review` |
| `... widened scope` | a candidate was added | the candidate, `org`, `confidence` |
| `... did not add a candidate` | a candidate with strong evidence was not added | the candidate, `org`, `confidence`, `reason`: `declined in review`, or who decided and why, such as `evidence: confidence 70 is below the policy's 80` |
| `... left a candidate for review` | a candidate has supporting evidence only | the candidate, `org`, `confidence`, `signals`, `recorded` |

A line about a candidate is logged once: a later run that concludes the
same of it says nothing. `recorded=false` means the session has no review
journal (automatic attribution is off), so the candidate is in no review
queue and the log line is the only record of it.

A candidate can be a domain whose own name was never stored, as when a
certificate of the organization is for `www` under a domain not seen
before. The scope admits stored assets, so `admitCandidate` stores the
domain's name first. Before, such a candidate was dropped without a word.

## Reading the candidates

`amass lens related-domains -org <name>` prints what the expansion scores:
every domain the stored evidence ties to the organization. That includes
the domains a run was given, since the same evidence ties them to it, and
the database does not record what a run had in scope. `-d` names the
domains the reader has in scope already, separated by commas; the lens
leaves those out and lists them on a last line
(`RelatedDomainsReport.Without`). The engine does not use it: it asks the
session's scope about each candidate.
