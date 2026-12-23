# OAM relationship semantics

The Open Asset Model says what each of its relationships means, in
`meanings.json` of the open-asset-model repository. An entry is keyed by
source type, label, relation type and destination type, and gives the
relationship's attribution, its purpose and a note on the choice. Amass reads
them through `graph.ModelMeaning` (`oam.RelationshipMeaning`) and keeps no
table of its own. The model's tests fail when a relationship has no meaning,
or a meaning no relationship.

A label is one the model defines now. Amass knows no earlier label: stored
data is given the current ones once, by the Asset Database's migrations.

## Attribution

What an edge says about who controls its **source** asset:

| Value | Meaning | Examples |
| --- | --- | --- |
| `controller` | The destination identifies a party controlling the source | DomainRecord `registrant_contact`, TLSCertificate `subject_contact` |
| `controls` | The source party controls the destination | Organization `website`, `subsidiary`, `account` |
| `same_subject` | The same subject in another form; attribution passes through | FQDN `registration`, `node`; ContactRecord `organization` |
| `shared` | Possibly shared with unrelated parties; attribution does not pass | TLSCertificate SANs |
| `infrastructure` | Technical dependency; reaches hosts and networks | FQDN `dns_record`, `port`, AS `announces` |
| `third_party` | A separate provider, issuer, registrar or operator | `issuer_contact`, `registrar_contact`, Service `provider` |
| `attribute` | Descriptive data | identifiers, addresses, phones |

The baseline follows the engine's scope association rules, which already
treat `registrant_contact`, `common_name`, `subject_contact`, `node` and
`registration` as tying assets together, and skip SANs.

## Vendor flag

Without `vendor`, a `third_party` destination is registry or protocol
infrastructure rather than a party the source chose to depend on: abuse
contacts, RDAP and WHOIS servers, OCSP and issuing-certificate URLs, and
issuing CA certificates. The vendors lens skips these relationships; every
other `third_party` one is a vendor dependency.

## Highest parent questions

For `ultimate_parent` goals, a path qualifies only if every step from the
asset to the first Organization passes owner attribution:
`same_subject` in either direction, `controller` followed forward, or
`controls` followed backward. The parent chain above that Organization
still follows `subsidiary` edges.

Organizations whose last non-passing link is `third_party` are reported
separately in `third_parties` and in the answer, for example:

```text
No organization is documented as the owner of owasp.org (asset 29448) in the
stored OAM paths, so no parent organization can be named. This does not prove
that none exists. Organizations connected only as third parties (providers,
issuers or registrars, not owners): let's encrypt (asset 2355) via
TLSCertificate issuer_contact.
```

## Other uses

The lenses read the same meanings: what an organization controls comes from
walking owner-attributing edges outward from it, and the parties it depends on
from its `third_party` and `infrastructure` connections. The `purpose` field
narrows a walk to registration, certificate, corporate, DNS or network
relationships.
