# Duplicate organizations

<!-- Generated from internal/semantics/duplicate_signals.json by `amass review signals duplicates -format markdown`. Edit that file, not this one. -->

Sources record one company several times: a certificate, an RDAP lookup and GLEIF can each create an organization under a different spelling. Amass proposes merging two stored organizations only from stored evidence. Each kind of evidence is a signal, listed here with why it counts, what stops it from misfiring, and when it can still mislead. The same text is shown by `amass review signals duplicates`.

## How signals decide

- Two strong signals, or one strong signal and a different signal that is not a tiebreaker, **propose** a merge. During enumeration a proposed merge is applied automatically when the session ends (with the `amass-ai` source on every moved relationship) unless attribution is set to `journal` or `off`, and only when its evidence includes a registry identity signal (a shared registry identifier or network handle, or the same jurisdiction and registration number) or a shared contact record together with the same name. An identifier that only an organization's own page declares for it (schema.org markup) is a lead to the registry and not the registry's word: such a merge waits for review. A registry identifier names one legal entity; a contact record is written by whoever registered a domain and is often reused across a parent, its subsidiaries and the firms that register domains for them, so with only an address beside it the proposal waits for review.
- One strong signal, or two signals of any strength, **needs review**: it waits in the review journal for a person. A pair linked only by a document's stated former name, with nothing against it, also needs review; a pair linked only by its name is not proposed.
- A **negative** signal lowers the score and keeps a pair from being merged automatically; without a strong signal it also keeps the pair out of review.
- A matching name is never strong: organizations in different jurisdictions often share a name and are different companies.
- A merge moves the duplicate's properties and relationships onto the organization that has more recorded evidence, then deletes the duplicate. Fields the kept organization lacks, such as its legal name, jurisdiction or registration number, are filled from the duplicate; a value is never replaced. The journal records everything the merge changed, so `amass review retract <id> -reviewer <name>` restores the duplicate and removes the relationships, properties and filled fields the merge added. A filled field that has changed since the merge is kept.

| Signal | Strength | Kind | Weight |
| --- | --- | --- | --- |
| [Same registry identifier](#shared_registry_identifier) | strong | identity | 0.50 |
| [Same jurisdiction and registration number](#shared_registration) | strong | identity | 0.50 |
| [Same internet registry handle](#shared_network_handle) | strong | identity | 0.50 |
| [Named by the same contact record](#shared_contact_record) | strong | identity | 0.45 |
| [Same platform account](#shared_platform_account) | supporting | identity | 0.25 |
| [Same official website](#shared_official_website) | supporting | identity | 0.25 |
| [A bare record of one organization's name](#bare_record_of_one_organization) | strong | identity | 0.50 |
| [Same name](#same_brand_name) | supporting | name | 0.20 |
| [Same address](#shared_location) | supporting | location | 0.15 |
| [Name is the other's abbreviation](#name_abbreviation) | supporting (tiebreaker) | name | 0.10 |
| [A document states one was formerly known as, or merged with, the other](#document_former_name) | supporting | document | 0.25 |
| [Different jurisdictions or registrations](#jurisdiction_conflict) | negative | conflict | 0.50 |
| [Different Legal Entity Identifiers](#conflicting_registry_identifier) | negative | conflict | 0.50 |
| [Recorded as parent and subsidiary](#parent_or_subsidiary) | negative | conflict | 0.50 |

<a id="shared_registry_identifier"></a>
## Same registry identifier

`shared_registry_identifier`: strong identity signal, weight 0.50.

**Finds:** Two organizations that carry the same Legal Entity Identifier, OpenCorporates ID, D-U-N-S number, SAM.gov Unique Entity ID, tax number, SEC Central Index Key or other registry identifier, and that share at least one name.

**Why it counts:** A registry identifier is issued to exactly one legal entity, so two organizations holding the same one are the same entity recorded twice. The names must also agree because enrichment can attach an identifier to the wrong organization; a shared identifier between organizations with unrelated names points to that mistake, not to a duplicate.

**Guards:**

- Counts only when the two organizations share a name after legal forms (Inc, LLC, Ltd and the like) are removed.
- A parent and subsidiary linked in the graph are never merged automatically, even with the same identifier (see parent_or_subsidiary).

**Can still mislead when:**

- Enrichment that matched a subsidiary to its parent's record gives both the parent's identifier.

**Identifier types:** `lei`, `ocid`, `duns`, `uei`, `ein`, `tin`, `gln`, `spglobal`, `sec cik`

<a id="shared_registration"></a>
## Same jurisdiction and registration number

`shared_registration`: strong identity signal, weight 0.50.

**Finds:** Two organizations registered in the same jurisdiction under the same registration number.

**Why it counts:** A company registry assigns each registration number once within its jurisdiction, so the pair identifies one legal entity. The same number in two different jurisdictions means nothing: registries number independently.

**Guards:**

- The jurisdictions must match exactly, including the subdivision (US-DE is not US-NV).

**Can still mislead when:**

- A registration number copied onto the wrong organization by enrichment.

<a id="shared_network_handle"></a>
## Same internet registry handle

`shared_network_handle`: strong identity signal, weight 0.50.

**Finds:** Two organizations that carry the same ARIN organization handle.

**Why it counts:** An internet registry issues an organization handle to one registrant, which uses it for every netblock and autonomous system it holds. Two stored organizations with the same handle are that registrant recorded twice, typically once from a registry lookup and once from a certificate or WHOIS record under a different spelling.

**Guards:**

- Point-of-contact handles are not organization handles and are not used.

**Can still mislead when:**

- A registry handle reassigned after an acquisition can sit on the old and new company.

**Identifier types:** `arin`

<a id="shared_contact_record"></a>
## Named by the same contact record

`shared_contact_record`: strong identity signal, weight 0.45.

**Finds:** One registration or certificate contact record that names both organizations.

**Why it counts:** A contact record describes one registrant. When it points to two organizations, the same registrant was recorded under two names, such as a brand and its legal name.

**Guards:**

- Placeholder and privacy-service organizations are never candidates.

**Can still mislead when:**

- A record that names a registrant and a separate administrative organization.

<a id="shared_platform_account"></a>
## Same platform account

`shared_platform_account`: supporting identity signal, weight 0.25.

**Finds:** Two organizations both linked to the same platform account, such as a social media profile or a code-hosting organization.

**Why it counts:** An account is linked to an organization only when something ties the profile to it: a handle that proves one of its domains, a website or email the profile names, or a person's review. Two organizations holding the same account were often recorded twice for one company. It is supporting rather than strong because an agency, a parent company or a shared brand can run one account for several organizations.

**Guards:**

- On its own, or with only a shared address, a pair waits for review; it is never merged automatically on accounts.
- A parent and subsidiary linked in the graph are never merged automatically (see parent_or_subsidiary).

**Can still mislead when:**

- A marketing agency's or a parent's account can be linked to every organization it runs it for.

<a id="shared_official_website"></a>
## Same official website

`shared_official_website`: supporting identity signal, weight 0.25.

**Finds:** Two organizations that both publish the same official website (Organization --website--> URL), compared by host without a leading www and by path, so http and https and a trailing slash do not keep them apart.

**Why it counts:** A registry, a grants database and the organization's own pages each record an organization with the website it gives, and one company recorded from two sources, or under its former name and its current one, gives the same site in both. It is supporting rather than strong because a parent and its subsidiaries, or a group of schools, can give one shared site.

**Guards:**

- On its own, or with only a shared address, a pair waits for review; it is never merged automatically on websites.
- A profile on a shared platform (a social network, a code host) or a page on a hosting provider's domain is never a website for this signal.
- A department's page under the institution's site has its own path and does not match the institution's homepage.
- A website more organizations give than the comparison's bucket limit is a shared one and pairs no one.
- A parent and subsidiary linked in the graph are never merged automatically (see parent_or_subsidiary).

**Can still mislead when:**

- A group of related organizations, such as a foundation and its institution, can give one website.

<a id="bare_record_of_one_organization"></a>
## A bare record of one organization's name

`bare_record_of_one_organization`: strong identity signal, weight 0.50.

**Finds:** An organization record that holds only a name (no identifier, registration, contact, account, website, address or corporate link), and another organization with facts of its own that is the only one holding that name.

**Why it counts:** Sources name companies in passing: a product's manufacturer, a network's provider, a document's publisher. Each such mention can create a record with nothing but the name. When exactly one organization with facts of its own carries the name, the bare record has nothing that could disagree with it and nothing else it could be, so the two are one company recorded twice.

**Guards:**

- Counts only when exactly one organization that is not bare holds the name: two such organizations of one name may be two companies, and the bare record waits until they are merged or told apart.
- A parent and subsidiary linked in the graph are never merged automatically (see parent_or_subsidiary).

**Can still mislead when:**

- Two companies of one name, only one of which Amass has facts about, would be joined: a bare record of the other is merged into the known one.

<a id="same_brand_name"></a>
## Same name

`same_brand_name`: supporting name signal, weight 0.20.

**Finds:** Two organizations whose names are the same once case, accents, punctuation, a governance wrapper such as 'The Trustees of' and legal forms such as Inc, LLC, Ltd or NV-SA are removed (org_names.json).

**Why it counts:** Sources spell one company's name differently: a certificate says 'Google Trust Services LLC' where another says 'Google Trust Services'. A matching name supports other evidence, but it is never strong: organizations in different jurisdictions often share a name and are different companies.

**Guards:**

- Never proposes a merge alone, and a jurisdiction conflict overrides it.

**Can still mislead when:**

- Unrelated companies with the same name in different countries or states.

<a id="shared_location"></a>
## Same address

`shared_location`: supporting location signal, weight 0.15.

**Finds:** Two organizations that share an address, directly or through their contact records, either as one stored location or as the same street address written differently ('5801 Smith Avenue' and '5801 Smith Ave, Suite 3110B'; see semantics/address_terms.json).

**Why it counts:** Two spellings of a company found in certificates or registrations usually carry the same street address. A shared address supports a name match, but on its own it describes a building, not a company.

**Guards:**

- An address tied to more organizations than the hub limit for addresses (10 until the database holds enough), or to more than three times that in organizations and contact records together (a registered agent, an office tower or an incubator), never counts.
- A street address counts only when its building number and street agree, with the postal code when both carry one; a shared city or region never counts.
- Never proposes a merge alone.

**Can still mislead when:**

- Office buildings, campuses and registered-agent addresses shared by unrelated companies.

<a id="name_abbreviation"></a>
## Name is the other's abbreviation

`name_abbreviation`: supporting name signal, weight 0.10. Tiebreaker.

**Finds:** An organization whose name is the initials of the other's name, such as ISRG and Internet Security Research Group.

**Why it counts:** Organizations are often recorded under their initials. Initials are short and collide often, so this only ranks candidates and sends a pair to review together with other evidence.

**Guards:**

- The abbreviation must have at least three letters.
- A tiebreaker: it never counts as the second signal that lets a strong signal propose.

**Can still mislead when:**

- Unrelated organizations with the same initials.

<a id="document_former_name"></a>
## A document states one was formerly known as, or merged with, the other

`document_former_name`: supporting document signal, weight 0.25.

**Finds:** A finding the document model read from a stored document that one organization was formerly known as, or merged with, the other, each named exactly as one of the pair's names.

**Why it counts:** Organizations announce renames and mergers in their own reports and press releases, often long before the registries catch up, and the quote was checked against the text. A stated former name ties two records of the same company together when nothing else does.

**Guards:**

- Supporting only: it weighs 0.15, 0.05 more when two or more distinct document versions state it, never more than 0.25 (see semantics/document_signals.json).
- The names must match the pair's names exactly (case and spacing aside); a fuzzy match gives nothing.
- It never helps a merge be applied automatically: a pair qualifies for that only on its other evidence.

**Can still mislead when:**

- A merger can create a new company rather than continue an old one, so the two records may be predecessor and successor rather than one company.
- A document can be wrong or out of date.

<a id="jurisdiction_conflict"></a>
## Different jurisdictions or registrations

`jurisdiction_conflict`: negative conflict signal, weight 0.50.

**Finds:** Two organizations registered in different countries, or in the same jurisdiction under different registration numbers.

**Why it counts:** Companies with the same name in different jurisdictions are separate legal entities, and one jurisdiction does not register one company twice. Either difference is evidence of two companies, so the pair is never merged automatically; a person who knows better can still merge it.

**Guards:**

- Counts only when both organizations have a jurisdiction; an unknown jurisdiction is not a conflict.

**Can still mislead when:**

- An organization whose recorded jurisdiction came from a wrong enrichment match.

<a id="conflicting_registry_identifier"></a>
## Different Legal Entity Identifiers

`conflicting_registry_identifier`: negative conflict signal, weight 0.50.

**Finds:** Two organizations that each carry a Legal Entity Identifier, and none in common.

**Why it counts:** Each legal entity has at most one LEI, so different LEIs mean different legal entities, even under the same name.

**Guards:**

- Counts only when both organizations carry an LEI.

**Can still mislead when:**

- An LEI attached to the wrong organization by enrichment.

**Identifier types:** `lei`

<a id="parent_or_subsidiary"></a>
## Recorded as parent and subsidiary

`parent_or_subsidiary`: negative conflict signal, weight 0.50.

**Finds:** Two organizations already linked as parent and subsidiary, as an organizational unit or as affiliates.

**Why it counts:** The graph records them as distinct organizations in a corporate structure. Merging them would erase that structure, so the pair is never merged automatically; when the link itself came from a bad match, a person can still merge them.

**Guards:**

- Applies to a direct link in either direction.
- Also applies to two organizations that are each a unit or subsidiary of a different parent, such as offices of one name at two colleges.

**Can still mislead when:**

- A subsidiary link created by an enrichment that matched the organization to its own record.
