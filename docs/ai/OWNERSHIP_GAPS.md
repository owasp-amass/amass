# Ownership gaps

Phase 2 starts with assets whose owner is not documented. The
`ownership_gaps` answer kind (planner answer `ownership_gaps`, Query lens
`ownership_gaps`, MCP `investigate` answer `ownership_gaps`) starts from an
Organization's controlled assets, or an FQDN's documented owner, and looks
outward for unattributed assets linked to that footprint by ownership
signals: shared registrant details, shared DNS verification tokens,
certificate key reuse, a private CA's issuing key, self-hosted name and
mail servers, SPF and DMARC delegation, web redirects into the
organization's names, reverse DNS in its namespace, the same DNS provider
account, shared analytics or tag identifiers, favicons and page content,
hosting and certificate co-listing, with a matching TLS (JARM)
fingerprint, page title and the organization's name as tiebreakers, and a
parked or for-sale page counting against ownership. The web fingerprints
are extracted by `internal/fingerprint`, which every collector (the HTTP
probes today, a web scraper later) uses so the stored values are the same.
SSH host key reuse is a strong signal compared only between addresses in
the organization's footprint and others. The SSH-Probes engine plugin
collects host keys in active enumeration, for in-scope public addresses
on port 22 unless the configuration's `scope.ports` leaves it out: it completes the SSH key exchange once per host key type
(Ed25519, ECDSA, RSA) and records each key's SHA-256 fingerprint and the
server's banner, and it never authenticates (no user name or credential is
sent).

Every signal, with what it finds, why it counts, the guards that stop it
misfiring and when it can still mislead, is defined in
`internal/semantics/signals.json` (each signal's owned-asset use) and documented in
[Ownership signals](SIGNALS.md), which is generated from that file. `amass
review signals` prints the same text, and `amass review proposals` shows the
rationale of each signal behind a proposal. Signals that compare values
(verification tokens, SPF and DMARC references, certificate key
identifiers, redirects, TLS fingerprints) use asset-db's value search (`repository.ValueFinder`) and are
skipped on an asset-db without it.

Assets documented as controlled by any organization are excluded; those are
partner signals, not gaps. Whether one is controlled is settled by a search
from the asset toward its owner, bounded by the owner step limit
(`LensLimits.OwnerSteps`, `-owner-steps`, MCP `owner_steps`). A search that
stops at that limit, or at the run's read limit, with paths left and no
owner found is inconclusive: the asset is left out of the candidates rather
than proposed, and listed in `undetermined_owners` (its type, label and how
many assets the search visited); the text answer names up to three. An
inconclusive search is never evidence that no one owns an asset.

A value held by more assets than the hub limit (see the main guard in
[Ownership signals](SIGNALS.md)) never counts. The report lists each value
a signal passed over this way in `hub_skips`: the value, what links it to
its holders (a relation label, or the property a search matched), how many
hold it, the limit and whether the database derived it (`internal/hubs`,
tuned by `internal/semantics/hubs.json`) or the fixed one applied. Each
signal's fixed limit, and whether the database may derive one for it, is
the `hub` parameter of its entry in `internal/semantics/signals.json`.
`options.hubs.derive: false`, or the lens `-fixed-hubs` flag, keeps every
limit fixed. The text answer names up to three of them. The
related lens reports its own skips the same way (`lens.HubSkip`,
`hubCheck` in `internal/lens/hub_skips.go`).

## Scoring

The score ranks candidates and is not a probability. Each signal is
strong or supporting, with a weight, in the catalog:

- **propose:** two strong signals, or a strong signal and a different
  second signal, and exactly one relationship can record the owner;
- **review:** any strong signal, two signals of any strength, or more
  than one possible relationship;
- **weak:** a single supporting signal.

A proposal is written without a person (attribution `auto`) only when
its evidence is more than one party's word (`lens.OneSidedOwnership`,
`voices.OneParty`): an authority's or both sides', or two parties'
between them. The voices are those of every candidate the relationship
would attribute, so a registrant contact that repeats the organization's
details (the candidate's word) is written when a certificate authority
lists its domain on the organization's certificate. Signals asserted by
the candidate alone, however many, wait for review, by the rule and by a
trained model alike: the values a candidate publishes to match the
organization's are public, and a registrant types what it likes.

A tiebreaker never counts as the second signal, and a negative signal
keeps a candidate at review at most.

Signals that read the same record are one observation (`observation` on a
signal's use in the catalog; `internal/lens/observation.go`). A certificate
with the key of one of the organization's gives both `certificate-key-reuse`
(its subject key identifier) and `certificate-public-key-reuse` (the hash
of its public key): one shared key, which used to count as two strong
signals and propose an ownership by itself. Of the signals of one
observation found for a candidate, one speaks (`speakers`): the one with
the most strong findings, then the one that adds the most to the score,
then the one found first. Only it counts toward **propose** and the score;
the others repeat it. Toward **review** every signal found still counts,
so a copied page (analytics ID, favicon and content of one page) waits for
a person though it is one observation. One signal found by two routes
(a phone and a postal address of one contact record) counts twice, as
before.

| Observation | Signals |
|:--|:--|
| `certificate-key` | `certificate-key-reuse`, `certificate-public-key-reuse` |
| `registration-contact` | `shared-registrant-details`, `shared-registrant-email-domain` |
| `security-txt-file` | `security-txt-shared-key`, `security-txt-reference` |
| `web-page` | `shared-analytics-id`, `shared-favicon`, `shared-page-content`, `shared-page-title` |
| `name-server-set` | `shared-nameserver-set`, `dns-provider-delegation-set` |

A strong signal whose evidence is stale counts as supporting
(`GapSignal.Stale`, set by `stalenessJudge.mark` beside `Contributed`;
`GapSignal.Lowered` is either). A relationship in the signal's witness
chain is stale when its source asset was last seen more than the signal's
window after the relationship was (`stale_after_days` on the signal's use
in the catalog: 60 for DNS and web evidence, 180 for registries and public
sources, none for certificates, documents, name comparisons and negative
signals). A relationship that a decision keeps, one of whose sources
starts with `amass-ai`, is never stale: an ownership that attribution or a
person recorded is not seen again by any collector. Details and the
configuration (`options.evidence_age`) are in HORIZONTAL_DISCOVERY.md
("Evidence that goes stale").

A signal without a name is its own observation. The catalog is checked
when it loads (`validObservations`): a name is carried by at least two
signals of a use, is no signal's ID, and is never on a negative signal.
`TestCatalogObservations` lists the groups, so a signal that joins or
leaves one is a deliberate change. The fixture tests that show each pair
is found together from one record are in
`internal/ai/signals_observation_test.go`.

Review-only signals (`lens.ReviewOnlyKind`: kind `document`, from what an
organization's documents state, and kind `declaration`, from a bug-bounty
program's scope) add to the score and can raise a candidate to review, but
`AutoDecision` and the ownership model are computed without them
(`lens.WithoutDocumentSignals`, `review.withoutDocumentEvidence`), so they
never cause or help cause an automatic write.

The bug-bounty signal (`bug-bounty-scope`, matcher `bounty_program_scope`)
runs for every controlled FQDN: an `Account` of type `bug_bounty_program`
(stored by `engine/plugins/bounty`) with an `in_scope` edge to the name is
read once per search. `lens.BountyAnchor` must tie the
program to the subject (its website, `Account --contact--> ContactRecord
--url--> URL`, in the subject's namespace, its `bounty_program_name` equal to the subject's name
after case and white-space folding, the platform's `txt_prefix` record on the
apex, or a policy, acknowledgments, hiring or contact URL in the apex's
security.txt (the `URL --contact--> ContactRecord --url--> URL` layout read
by `readSecurityTxt`, with the field in the `url` edge's evidence) pointing at the program page
with every part of the handle in its path). Its other `in_scope` assets, at
most 200, become candidates; names under `cloud_providers.json` hosting
domains and the platforms' own hosts are skipped. The horizontal
`bug-bounty-scope` signal (supporting) uses the same anchor
(`bountyScopePivot`) over the apex and up to 200 of its `node` hosts.
Platforms and feeds are in `internal/semantics/bounty_platforms.json`.

An organization is known by more than the name it shows: its legal name,
and the names it claims (`Organization --id--> Identifier` of the `org_name`
or `legal_name` type), such as the one a merge kept when it showed the other
(a renamed college keeps its old name on show when neither name is more
complete). The name-token signal reads every one of them
(`gapSearch.knownNames`). So do the collectors that search an outside source
by name (Wikidata's official websites, GLEIF, EDGAR, ProPublica, TED,
USAspending, US grants, OCDS and OpenStreetMap): `org.SearchNames` gives the
shown name first, then the others, leaving out the same name written
another way and an acronym of a longer name (one word of at most five
letters), at most three. Organization resolution and duplicate detection
already read the claims.

One scorer serves every signal catalog: `lens.ScoreSignals(use, signals,
attachable)` (`internal/lens/score.go`), where the use picks the catalog and
the rule. Owned-asset and duplicate signals use the corroboration rule
above (`corroborationScore`: weights add, propose, review or weak);
related-domain and infrastructure signals use noisy-OR (`noisyORScore`: a
0 to 100 confidence, strong when a strong signal is found). `ScoreGap`,
`HorizontalScore` and `InfrastructureScore` call it.
`TestOneScorerKeepsEveryScore` keeps the scorers as they were before they
were joined and checks that every use scores the same over all single
signals and pairs of each catalog.

Each matcher takes only its own parameters (`internal/lens/signal_params.go`).
A key no matcher takes fails to decode; one another matcher takes (a
`min_servers` on a `txt_token` signal) is refused when the catalog loads, as
is `hub` on a matcher that does not pivot on a shared value; and the
parameters a matcher needs are checked in one place (`requiredParams`).

A trained ownership model replaces these rules (see Learning from reviews).

## Attachment

The proposed relationship is the one OAM relationship that would attribute
the candidate's ownership chain to the subject, found from the semantics
table. It goes from the closest asset on the chain that can be attributed
to an Organization (`same_subject` or `controller` toward Organization, or
`controls` from Organization): for example `ContactRecord --organization-->
Organization` or `Organization --website--> URL`. The answer lists the
assets that relationship would bring under the subject. A candidate with no
such asset is reported without a proposal: recording its owner would need
new records.

The lens only proposes. What gets written is decided by the attribution
mode, during enumeration or by a reviewer.

## During enumeration (automatic)

Most users never ask these questions, so the engine's `AI-Attribution`
plugin answers them while an enumeration runs. It needs no model. Its
handlers note each arriving Organization, ContactRecord, DomainRecord,
IPNetRecord, AutnumRecord, FQDN, IPAddress and TLSCertificate. Once an
in-scope organization has been seen and the signals settle (5 seconds of
quiet, or at least once a minute while the enumeration is busy), a pass
runs the ownership-gap lens for each in-scope organization whose footprint
includes one of the enumeration's domains (`-d`). After a pass, the next
waits at least four times as long as that pass ran (`passSpacing`), so a
large footprint (an 8-second pass) is searched at most every 40 seconds
and attribution takes no more than a fifth of a core. Each pass then:

- writes each `propose` proposal as described under Review and write, with
  the reviewer recorded as `amass-ai (automatic)`;
- proposes the assets the relationship brings under the organization to
  the session scope, which decides as it does for the Horizontals plugin
  (`attribution/scope.go`, `attribution/evidence.go`). The request carries
  the ownership's own signals, each at its catalog strength with who is
  speaking (`ownershipEvidence`), and its score as the confidence. So the
  ownership is recorded on the count of its signals, and what it brings
  enters scope only when an authority or both sides say so, or two parties
  together: one party's word, such as two signals from the candidate's own
  records, leaves the asset out of scope (logged as `AI attribution's
  ownership did not widen the scope`, with the scope's reason). A strong
  signal that rests on a contribution, or that only a reviewer may count,
  goes as supporting. An ownership a trained model decided adds the
  model's decision, which admits by itself, unless the signals are one
  party's word alone: then the model's answer admits nothing, as for a
  related domain. The expansion policy's confidence applies to the
  ownership's score (nothing is widened when it is above 100). It used to
  send one strong signal that named nobody, `ownership-attribution`, which
  the scope took for a decision and admitted at confidence 100, whoever
  had spoken;
- records what became of each domain, netblock and autonomous system it
  proposed as a scope expansion in the review journal
  (`review.ScopeExpansion`, the `hdom-` proposals the Horizontals plugin
  records): applied when the scope admitted it, so that `amass review
  applied` lists it, a person can retract it and the re-check retracts it
  when its evidence is gone; pending when the scope left it out, for a
  person. An asset a person declined, or holds for review, is not
  proposed. One a person approved is admitted on that approval, and since
  an ownership is written once and its assets are never proposed again,
  every pass admits the organization's approved expansions that are
  stored and not yet in scope (`admitApproved`). The record names the
  ownership proposal that brought the asset (`ScopeExpansion.Ownership`),
  which `amass review proposals` shows and which tells
  `amass review precision` that its signals are ownership signals:
  they are judged there in a list of their own, by what people decided
  about the scope expansion. Assets of other types (an address, a
  registration or contact record, a certificate) that the scope leaves
  out share ONE pending record for the ownership
  (`review.ScopeGainsType`, `OwnershipGains`; its `Asset` is the
  ownership proposal's ID and `Gains` lists the assets; written by
  `recordRest` in `attribution/gains.go`, logged as `AI attribution left
  an ownership's other assets for review`). Whether the ownership's
  evidence is enough to widen the scope is one question, so a person
  answers it once and it counts once in the precision report. Approving
  it admits the listed assets at the next pass (`admitGains`); rejecting
  it keeps them out, and later passes do not propose them again. A
  pending record whose assets all came into scope another way (an address
  inside a netblock admitted since) is retracted by the re-check reviewer
  (`settleGains`), since nothing is left to decide;
- leaves `review` proposals in the journal for a person.

Organizations an enumeration only touched, such as certificate
authorities and other vendors pulled into scope, are not attribution
roots: their footprints hold none of the enumerated domains.

A pending pass counts as session work, so `amass enum` does not finish
before it runs, and anything it adds is enumerated in the same session.

| Setting | YAML (`options.ai`) | Environment | Default |
| --- | --- | --- | --- |
| Mode: `auto`, `journal` (write nothing automatically) or `off` | `attribution` | `AMASS_ATTRIBUTION` | `auto` |
| Review journal | `journal` | `AMASS_REVIEW_JOURNAL` | `ai-review.jsonl` in the output directory |

The environment variables apply to the engine process. The journal is
always kept, because it is what makes a person's decision stick: a
proposal that was rejected or retracted is never written again, and one
still pending is written once its evidence reaches `propose`.

## Review and write

Advanced users can review the journal with `amass review`, which uses the
same journal by default (`-journal` overrides it); nothing is written by
these commands without a named reviewer. See [Lenses and review](../LENSES.md)
for every review command. `ask` records the gap answer's proposals (propose
and review decisions with exactly one attachment) in the journal, with
their signals and evidence lines. Asking again does not duplicate a
proposal; its ID is a hash of the relationship it would write.

```bash
amass ai -model qwen3:8b \
  -question "Which assets probably belong to OWASP Foundation but are not attributed to it?" ask
amass review proposals
amass review approve own-1a2b3c4d5e6f7a8b -reviewer jeff
amass review reject own-1a2b3c4d5e6f7a8b -reviewer jeff
amass review retract own-1a2b3c4d5e6f7a8b -reviewer jeff
```

`approve` re-reads both entities, checks that their types still match the
proposal and that OAM defines the relationship (`oam.ValidRelationship`,
SimpleRelation only), and writes it with asset-db's `CreateEdge` and a
`SourceProperty` named `amass-ai` whose confidence is the score times 100.
This is how Amass plugins record relationships, so the written edge looks
like collected data except for its source, and every later answer that
cites it shows `amass-ai`. When the relationship is already stored, nothing
is written and the existing edge is recorded. `reject` records the decision
and writes nothing. `retract` undoes an applied proposal, automatic or not:
it deletes the edge, or only its `amass-ai` source when another source also
recorded the relationship. The journal keeps every proposal, decision,
reviewer and edge ID.

No OAM relationship types are added: a proposal uses only relationships OAM
already defines.

An automatic write stays tied to its evidence. When an enumeration finishes
in `auto` mode, the engine re-checks every relationship automatic
attribution wrote: if a relationship its proposal's evidence was read from
no longer exists (a contact's shared phone was corrected, a record was
merged), the write is retracted and recorded with the reviewer
`amass-ai (re-check)`. Unlike a person's retraction, this one does not stop
the relationship from being written again: the next pass writes it if the
remaining evidence still supports it. Re-check retractions are not training
labels, and writes a person approved are never re-checked.

## Learning from reviews

The scoring weights above are a starting point. Every approve, reject and
retract a person records is a labeled example: approvals are positive,
rejections and retractions negative. No `amass-ai` decision (automatic
writes, model decisions, re-checks) and no model advice is a label, so the
model does not learn from its own decisions.

```bash
amass ai train -kind ownership
```

(`internal/ai/adjudicator.go`: ownership is one `AdjudicatorKind`, with
horizontal expansion; `amass ai train` trains every kind with at least 20
labels, and `amass ai status` reports each.)

trains a small logistic model (task `ownership_attribution`, features
`ownership-signals-v1`) and keeps it where the journal is: as a record of
the Asset Database journal's `models` topic when the journal is kept there,
so every engine on the database uses the newest, otherwise as
`attribution-model.json` beside the journal file. The engine loads it at
the start of each enumeration. Its
features are the counts of each signal kind and one feature per kind and
route (`identity:Phone`, `hosting:IPAddress`, `colisting:san_dns_name`), so
new signal kinds become features without code changes. Training needs at
least 40 reviewed proposals across 20 independent cases, holds a fifth out
for evaluation and refuses a model whose held-out precision is below 0.9.
The probability needed for an automatic write is set just above the highest
score any rejected or retracted proposal received, and never below 0.7.

With a model, it decides which attachable proposals are written, its
probability becomes the written confidence, and the journal records the
model ID and score. Without one, the rules above decide.

A model also learns to reject when, on the held-out decisions, its
predictions of rejection reach the same precision
(`classify.LinearModel.Rejects`; the reject bar, `SkipThreshold`, is set just
above one minus the lowest score any approved proposal received, never below
0.7). Models trained before this have no `rejects` and never reject. In
`auto` mode a proposal it rejects (`RejectsAt`) is recorded as rejected by
`review.ClassifierReviewer(model)`, once. `review.Redecidable` keeps such a
rejection open to automatic attribution, so a later model can still write
it; a person can approve it, or retract it, which records it pending under
their name. A proposal a person put back for review is never decided
automatically, by a model or the rules.

## Model advice

```bash
amass ai -model qwen3:8b review
```

asks the language model to recommend approve, reject or unsure for each
pending proposal without verified advice (`-proposal ID` for one,
`-scan-limit` to bound how many). The model sees only the proposal and its
numbered evidence. Its rationale must cite that evidence, and the same
citation checker that verifies cited summaries rejects advice that cites
nothing, cites unknown items or names assets its citations do not mention;
the model gets one retry. Advice is recorded in the journal and shown by
`proposals`. It never approves, rejects or writes anything, and it is
never a training label.
