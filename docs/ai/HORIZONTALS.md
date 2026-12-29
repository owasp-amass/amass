# Horizontal domain correlation

<!-- Generated from internal/semantics/signals.json (related-domain uses) by `amass review signals domains -format markdown`. Edit that file, not this one. -->

Horizontal correlation associates more registered (apex) domains with a target organization, so an enumeration's scope can be made more complete. Each kind of evidence is a signal, listed here with why it counts, what stops it from misfiring, and when it can still mislead. The same text is shown by `amass review signals domains`.

## How signals decide

- The `related` lens surfaces a candidate apex domain for every signal that supports it, recording the strongest signal's confidence (its weight times 100) and the evidence; it never changes scope itself.
- During enumeration the scope-expansion decision scores a candidate over its signals, with provider- and proxy-owned shared values excluded and a name match never sufficient on its own, and is reevaluated as new evidence arrives. The classifier reads the same catalog.
- A **strong** signal is direct ownership evidence (a shared registrant or certificate-subject organization, an official website); a **supporting** signal (a shared name server) corroborates but can be shared infrastructure.
- A candidate is added without a person only when who is speaking allows it ([Who asserts the evidence](#who-asserts-the-evidence)). A strong signal asserted by an `authority`, or `mutual`, is enough alone. Any other strong signal needs a second party: one more signal, strong or supporting, asserted by someone else. A `public` source is no second party to the `candidate`, since whoever writes the candidate's records can write to it too. One party's word, however many signals carry it, waits for review, and a model's opinion of it is kept as advice. A strong signal that rests on what an assistant contributed counts as supporting. When a model decides admissions, it is asked about a candidate the rule would add, too: its admission adds the candidate, and any other answer leaves it for a person, with the answer as advice.
- A **negative** signal counts against a candidate: it lowers the confidence by its weight, and a candidate that has one is never added by a rule or a model. It waits for a person.
- Signals that read the same record share an **observation**, named with each of them below, and are one voice in the confidence, at the largest of their weights: a mail exchanger inside the organization's domain and a second, shared one are one set of MX records, not two findings.
- Evidence **goes stale** when a record it rests on was not seen again although the asset it belongs to was, for longer than the signal allows (shown with each signal that ages). A strong signal whose evidence is stale counts as supporting, as one that rests on a contribution does: it is still a voice, and never the strong one.
- A strong signal found only through domains the expansion admitted by itself, by the admission rule or a model with no person's approval, counts as supporting too: an admission that went wrong, such as a site a vendor hosts and tags with its own analytics containers, does not admit more on its own. The same signal through a domain the run started from, or one a person approved, stays strong. A candidate found only through such domains waits for a person, whatever a model makes of it, and is left out when all that found it is the servers such a domain uses (its name servers, mail exchangers and SOA record): those are its hosting company's. A site named after the organization is one named after a domain the run started from or a person approved.

| Signal | Strength | Kind | Weight | Asserted by |
| --- | --- | --- | --- | --- |
| [Listed in the organization's bug-bounty program](#bug-bounty-scope) | supporting | declaration | 0.70 | subject |
| [Email authentication delegated to the organization](#spf-authorizes) | supporting | infrastructure | 0.55 | candidate |
| [Web redirect to the organization](#web-redirect-to-organization) | strong | web | 0.70 | candidate |
| [The organization's site redirects to it](#organization-redirects-to) | supporting | web | 0.45 | subject |
| [Same DNS provider delegation set](#dns-provider-delegation-set) | supporting | infrastructure | 0.70 | candidate |
| [Shared analytics or tag identifier](#shared-analytics-id) | strong | identity | 0.70 | candidate |
| [Shared favicon](#shared-favicon) | supporting | content | 0.60 | candidate |
| [Shared page content](#shared-page-content) | supporting | content | 0.60 | candidate |
| [Web page names the organization](#page-names-organization) | supporting | declaration | 0.50 | candidate |
| [Shared registrant organization](#shared-registrant-org) | strong | identity | 0.70 | candidate |
| [Shared certificate subject organization](#cert-subject-org) | strong | identity | 0.75 | authority |
| [Shared name server](#shared-name-server) | supporting | infrastructure | 0.65 | candidate |
| [Allowed cross-origin by the organization's site](#allowed-origin) | supporting | web | 0.55 | subject |
| [Declares the same app from the organization's namespace](#shared-app-association) | strong | identity | 0.70 | candidate |
| [Declares the same app from another namespace](#shared-vendor-app) | supporting | identity | 0.30 | candidate |
| [Declares an app from the same developer account](#shared-app-publisher) | supporting | identity | 0.50 | candidate |
| [Shares saved sign-ins with the organization's site](#shared-sign-in) | strong | identity | 0.70 | subject |
| [Shared DIRECT ad seller account](#shared-ads-seller) | strong | identity | 0.70 | candidate |
| [Domain an ad system gives for the organization's seller account](#ads-seller-domain) | supporting | identity | 0.50 | authority |
| [Owner domain named in the organization's ads.txt](#ads-owner-domain) | supporting | declaration | 0.50 | subject |
| [Names the organization as its owner in ads.txt](#ads-owned-by) | supporting | declaration | 0.50 | candidate |
| [Publisher site of the organization's verified Maven group](#package-publisher-site) | strong | declaration | 0.70 | subject |
| [Named by the organization's published packages](#package-website) | supporting | declaration | 0.50 | subject |
| [SOA administrator mailbox at the organization's domain](#soa-mailbox-own-domain) | strong | dns | 0.70 | candidate |
| [Shared SOA administrator mailbox](#shared-soa-mailbox) | supporting | dns | 0.50 | candidate |
| [Name server run by the organization](#name-server-own-domain) | strong | dns | 0.75 | candidate |
| [Mail exchanger run by the organization](#mx-own-domain) | strong | dns | 0.70 | candidate |
| [Sends all its mail through the organization](#spf-authorizes-exclusive) | strong | dns | 0.70 | candidate |
| [Shared mail exchanger](#shared-mx) | supporting | infrastructure | 0.60 | candidate |
| [DMARC reports to the organization](#dmarc-reports-to) | strong | infrastructure | 0.70 | candidate |
| [Official website](#official-website) | strong | identity | 0.80 | public |
| [A page the organization lists](#website-page) | supporting | identity | 0.30 | public |
| [Shared identity tenant](#shared-identity-tenant) | strong | identity | 0.75 | authority |
| [Shared site-verification token](#shared-verification-token) | strong | dns | 0.65 | candidate |
| [Shared certificate-authority account](#shared-acme-account) | strong | dns | 0.70 | candidate |
| [Shared mail, DMARC or status page account](#shared-service-account) | strong | dns | 0.65 | candidate |
| [Shared federation signing certificate](#shared-signing-certificate) | strong | identity | 0.70 | candidate |
| [Named in the reverse DNS of the organization's network](#reverse-dns-own-network) | supporting | dns | 0.50 | subject |
| [Host inside the organization's network, confirmed both ways](#host-in-own-network) | strong | dns | 0.80 | mutual |
| [Zone answered by the organization's name server](#zone-on-own-name-server) | strong | dns | 0.85 | mutual |
| [DMARC reports accepted by the organization's domain](#dmarc-reports-accepted) | strong | infrastructure | 0.85 | mutual |
| [Resolves into the organization's network](#resolves-into-own-network) | supporting | dns | 0.30 | candidate |
| [Name that imitates the organization's domain](#lookalike-name) | negative | name | 0.50 | candidate |
| [Redirect target named for someone else](#partner-redirect-name) | negative | name | 0.50 | candidate |
| [Primary server of the organization's zone](#soa-primary-server) | supporting | dns | 0.45 | subject |
| [Linked from the organization's verified platform profile](#profile-website) | supporting | declaration | 0.40 | subject |
| [Linked from the organization's homepage and named after it](#homepage-link-named) | supporting | declaration | 0.50 | subject |
| [Linked from the organization's homepage, and its homepage answers](#homepage-link) | supporting | declaration | 0.40 | subject |
| [Linked from many of the organization's pages and named after it](#site-link-named) | supporting | declaration | 0.50 | subject |
| [Its homepage links to the organization's site](#links-to-organization) | supporting | declaration | 0.45 | candidate |
| [Named by the organization's code-host organization](#code-host-website) | supporting | declaration | 0.50 | subject |

## Who asserts the evidence

Each signal records who is speaking when its evidence is found. An asset can say anything about itself, so the same evidence is worth more when the other side, or a party that checks, says it too. The value is shown with each signal below. For a related domain it decides whether the evidence is enough to add the domain without a person: see [How signals decide](#how-signals-decide).

| Asserted by | Who is speaking |
| --- | --- |
| `candidate` | The asset being judged, in its own records: its DNS, its pages, its registration. |
| `subject` | The organization, in its own records and assets. |
| `authority` | A third party that checks before it records, such as a certificate authority or an address registry. |
| `public` | A third party that anyone can write to, such as a public knowledge base or a profile on a platform. It seconds the organization's word, never the candidate's. |
| `mutual` | Both sides, each confirming the other. |

<a id="bug-bounty-scope"></a>
## Listed in the organization's bug-bounty program

`bug-bounty-scope`: supporting declaration signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain that a public bug-bounty program lists in scope beside one of the organization's names, when the program is tied to the organization by its website, its exact name, the platform's verification TXT record on the organization's domain, or a link from the organization's security.txt.

**Why it counts:** A program's scope is the organization's own public list of the assets it is responsible for, so the other domains it lists are usually the organization's. It is supporting rather than strong because it is review-only evidence: a scope can list a partner's or a vendor's domain, or a subsidiary that is a separate organization.

**Asserted by:** `subject`. The bug-bounty program tied to the organization lists it in scope.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only programs tied to the organization count.
- Names under cloud providers' hosting domains and the platforms' own sites are skipped.
- Never expands scope on its own.

**Can still mislead when:**

- A vendor-hosted tenant or a partner's system can be listed so researchers may test it.
- A parent's program can cover subsidiaries and acquisitions that are separate organizations.

The same evidence is also ownership evidence: see [Listed in the organization's bug-bounty program](SIGNALS.md#bug-bounty-scope).

<a id="spf-authorizes"></a>
## Email authentication delegated to the organization

`spf-authorizes`: supporting infrastructure signal, weight 0.55 (confidence 55).

**Finds:** Another registered domain whose SPF record delegates its sending (include: or redirect=) to a domain the organization owns.

**Why it counts:** An SPF include or redirect names a domain allowed to send mail as the publishing domain. Delegating to a domain the organization controls means the organization's mail infrastructure sends on the other domain's behalf, which is evidence of common administration. It is supporting rather than strong because a provider's SPF macro is included by many unrelated customers.

**Asserted by:** `candidate`. The other domain's SPF record names the organization's domain.

**Observation:** `spf-record`, the record [Sends all its mail through the organization](#spf-authorizes-exclusive) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A domain that sends all its mail through the organization, when few domains do, gives the strong spf-authorizes-exclusive signal instead.
- An SPF domain referenced by more distinct apex domains than the lens cap is a shared sending provider (a mail provider's SPF macro) and is skipped, not scored.
- An SPF domain a known mail-policy provider operates is skipped regardless of coverage.
- Only the organization's own domains are used as the SPF anchor. For a domain another signal already found, a reference to a name below one of them (include:_spf.example.com) counts as well; it proposes no domain.

**Can still mislead when:**

- A hosting or email provider's SPF macro domain is included by all of its customers.
- A domain can keep an include for a service it no longer uses.

**Hub limit:** 25, fixed.

The same evidence is also ownership evidence: see [Email authentication delegated to the organization](SIGNALS.md#spf-authorizes).

<a id="web-redirect-to-organization"></a>
## Web redirect to the organization

`web-redirect-to-organization`: strong web signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose web service or crawled page redirects to one of the organization's own hosts (Service or URL --redirects_to--> URL --domain--> FQDN).

**Why it counts:** Organizations point the domains they hold, such as typo, campaign, brand and legacy domains, at their main site, and the redirect is set by whoever runs the other domain's site.

**Asserted by:** `candidate`. The other domain's own web service sends its visitors to the organization's site.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- The redirect target must be a host inside one of the organization's own registered domains.
- A host that redirects to more than 10 registered domains is a shortener or an aggregator and is skipped, as is a shared platform's or an identity provider's host.
- Being one party's word, it widens scope only with a second party's evidence; a look-alike name counts against it.

**Can still mislead when:**

- A squatter can redirect a look-alike domain to the real site to look legitimate.
- Affiliates, resellers and news sites forward to an organization's pages.

**Hub limit:** 10, fixed.

The same evidence is also ownership evidence: see [Web redirect to the organization](SIGNALS.md#web-redirect-to-organization).

<a id="organization-redirects-to"></a>
## The organization's site redirects to it

`organization-redirects-to`: supporting web signal, weight 0.45 (confidence 45).

**Finds:** Another registered domain that one of the organization's own hosts moved its whole site to: the host's home page (its web service's answer, or a crawled page with no path) redirects to the other domain's apex or www home page (Service or URL --redirects_to--> URL --domain--> FQDN).

**Why it counts:** An organization that moved its site to a new name sends its visitors from the old home page to the new one. It is supporting because a home page can also be forwarded to a partner's site.

**Asserted by:** `subject`. The organization's own web service sends its visitors to the other domain.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only services and crawled pages on the organization's own hosts are read; a host that is an alias into another registered domain (a SaaS platform's) is skipped.
- Only a home page redirecting to the other domain's apex or www home page counts: a vanity host redirecting to the organization's tenant at a vendor (a name under the vendor's domain) or a deep link into a vendor's application is not a site that moved.
- A host that more than 10 registered domains redirect to is a shared service and is skipped, as is a shared platform's or an identity provider's host.
- Never expands scope on its own.

**Can still mislead when:**

- Sign-in, payment, ticketing and donation pages are often a vendor's site the organization sends its visitors to.
- A link shortener or tracking redirect on the organization's site points wherever a campaign does.

**Hub limit:** 10, fixed.

<a id="dns-provider-delegation-set"></a>
## Same DNS provider delegation set

`dns-provider-delegation-set`: supporting infrastructure signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose registration lists exactly the same full set of at least four name servers as one of the organization's own domains, all from a provider that gives each account or hosted zone its own set drawn from a large pool (dns.json assignment unique_set, such as an Amazon Route 53 delegation set).

**Why it counts:** Route 53 gives each hosted zone four name servers chosen from thousands, and an account can reuse one delegation set across its zones. An identical full set recurring by chance is vanishingly rare, so two domains sharing it are almost certainly in one provider account. It is supporting rather than strong for scope expansion because one account shows a common operator, not a common owner: agencies, resellers and managed-service providers run many clients' zones from one account. On its own it sends the domain to review; with a strong signal it expands scope. For owned-asset, where nothing is collected, the same evidence is strong.

**Asserted by:** `candidate`. The other domain's delegation lists the provider's name servers; whether the provider answers for it from the same account is not checked.

**Observation:** `name-server-records`, the record [Shared name server](#shared-name-server), [Name server run by the organization](#name-server-own-domain) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- The whole set must match: every name server, at least four, all from the one unique_set provider.
- Only name servers reached from the organization's own domain records are used as anchors.
- A set listed by more distinct apex domains than the hub limit for name servers is skipped.

**Can still mislead when:**

- A reseller, agency or managed-service provider can host many clients' zones in its own account, so the domains share an operator rather than an owner.

The same evidence is also ownership evidence: see [Same DNS provider delegation set](SIGNALS.md#dns-provider-delegation-set).

<a id="shared-analytics-id"></a>
## Shared analytics or tag identifier

`shared-analytics-id`: strong identity signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose web service embeds the same analytics or tag-manager identifier (a Google Analytics or Tag Manager property, a Facebook pixel and the like) as one of the organization's own services.

**Why it counts:** An analytics or tag-manager property is registered to one account and embedded by that account's own sites to report their traffic together. Two sites carrying the same property identifier are administered by the same account, which is strong evidence of common control. The identifier is a shared Identifier asset, so the match is a one-hop graph pivot, not a value scan.

**Asserted by:** `candidate`. The other domain's pages carry the identifier, which anyone can copy from the organization's pages.

**Observation:** `web-page`, the record [Shared favicon](#shared-favicon), [Shared page content](#shared-page-content) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A default or signal-free identifier value is skipped (internal/semantics/fingerprint_defaults.json).
- An identifier embedded on more distinct apex domains than the hub limit for its fingerprint type is treated as a shared marketing or agency account, not common ownership, and is skipped.
- Only identifiers on the organization's own services are used as anchors.
- An identifier that a party serving the organization's host (its name servers, or the target of its CNAME) also carries on its own site is that provider's tag, which it puts on every site it builds or hosts, and ties none of the sites that carry it.

**Can still mislead when:**

- A marketing agency can embed one analytics property across several unrelated clients.
- A template or theme can ship a placeholder property identifier that several unrelated sites keep.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

The same evidence is also ownership evidence: see [Shared analytics or tag identifier](SIGNALS.md#shared-analytics-id).

<a id="shared-favicon"></a>
## Shared favicon

`shared-favicon`: supporting content signal, weight 0.60 (confidence 60).

**Finds:** Another registered domain whose web service serves a favicon with the same hash as one of the organization's own services.

**Why it counts:** Organizations reuse one brand favicon across their sites, so two services serving a byte-identical favicon are often the same operator's. It is supporting rather than strong because content-management frameworks and hosting panels ship default favicons that many unrelated sites keep unchanged.

**Asserted by:** `candidate`. The other domain's site serves the icon, which anyone can copy.

**Observation:** `web-page`, the record [Shared analytics or tag identifier](#shared-analytics-id), [Shared page content](#shared-page-content) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A default or framework favicon hash is skipped (fingerprint_defaults.json).
- A favicon served by more distinct apex domains than the hub limit for its fingerprint type is treated as a shared default or CDN asset and is skipped.
- Only favicons on the organization's own services are used as anchors.

**Can still mislead when:**

- A framework, CMS theme or hosting panel ships a default favicon that unrelated sites keep.
- A hosting provider can serve one favicon across many parked or placeholder sites.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

The same evidence is also ownership evidence: see [Shared favicon](SIGNALS.md#shared-favicon).

<a id="shared-page-content"></a>
## Shared page content

`shared-page-content`: supporting content signal, weight 0.60 (confidence 60).

**Finds:** Another registered domain whose web service returns a page body with the same hash as one of the organization's own services.

**Why it counts:** A byte-identical, non-trivial page body served from two domains is usually one deployment answering on both, which is evidence of common control. It is supporting because parked, placeholder and default-install pages are identical across many unrelated domains.

**Asserted by:** `candidate`. The other domain serves the page, which anyone can copy.

**Observation:** `web-page`, the record [Shared analytics or tag identifier](#shared-analytics-id), [Shared favicon](#shared-favicon) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A default, parked or placeholder page hash is skipped (fingerprint_defaults.json), and only normalized bodies above a minimum size are hashed at collection.
- A body served by more distinct apex domains than the hub limit for its fingerprint type is treated as a shared parked or default page and is skipped.
- Only page bodies on the organization's own services are used as anchors.

**Can still mislead when:**

- Parking services, registrars and hosting providers serve one placeholder body across many unrelated domains.
- A CDN error or maintenance page can be identical across unrelated sites.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

The same evidence is also ownership evidence: see [Shared page content](SIGNALS.md#shared-page-content).

<a id="page-names-organization"></a>
## Web page names the organization

`page-names-organization`: supporting declaration signal, weight 0.50 (confidence 50).

**Finds:** A candidate another signal already found whose own homepage, as crawled or as a web archive captured it, names the organization as its publisher: a copyright notice for one of the names the organization is known by (its name, its legal name, or a name it claims, such as a former one), or schema.org Organization markup with that name. The archived homepage of a candidate left for review is read while it is examined, from the archive and never from the candidate's servers, and only its notices are kept.

**Why it counts:** A site's footer and its structured data name whoever publishes it, so an athletics, alumni or event site the organization runs names the organization. It is supporting because a vendor or an agency that builds a site for a client publishes the client's name too, and a template can keep another organization's copyright line.

**Asserted by:** `candidate`. The candidate's own homepage names the organization as its publisher.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only corroborates a candidate another signal found; a page naming the organization never makes a candidate on its own.
- The name must follow a copyright marker (©, (c) or Copyright) or be the name of a schema.org Organization; a mention anywhere else on the page never counts.
- Names shorter than six characters and placeholder organization names never count.
- Never expands scope on its own.

**Can still mislead when:**

- A booster club, foundation or fan site can carry the institution's name in its footer.
- An archived homepage can be years old, from before the site changed hands.

The same evidence is also ownership evidence: see [Web page names the organization](SIGNALS.md#page-names-organization).

<a id="shared-registrant-org"></a>
## Shared registrant organization

`shared-registrant-org`: strong identity signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose WHOIS/RDAP registrant contact names the same organization as the target's.

**Why it counts:** The registrant organization on a domain record is the party that registered the domain, recorded by the registry. When two domains name the same organization as registrant, the same party registered both, which is direct evidence they belong to the same footprint.

**Asserted by:** `candidate`. The other domain's registration names the organization, and a registrant types that in.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A WHOIS privacy or registrar proxy (for example Domains By Proxy, LLC) is never an anchor: thousands of unrelated domains share one, so the match is suppressed (internal/registrant).
- A placeholder or redaction organization value is excluded the same way.
- A matching organization name alone, with no shared registrant record, is never sufficient: unrelated companies share names across jurisdictions.

**Can still mislead when:**

- Resellers, registrars and agencies sometimes register domains for clients under their own organization.
- A parent holding company can be the registrant of record for legally separate subsidiaries.

<a id="cert-subject-org"></a>
## Shared certificate subject organization

`cert-subject-org`: strong identity signal, weight 0.75 (confidence 75).

**Finds:** The apex domains covered by a TLS certificate (its common name and DNS subject-alternative names) whose subject contact names the organization.

**Why it counts:** An organization-validated certificate carries a subject organization the certificate authority verified against the requesting entity. The apex domains such a certificate covers were presented together by that organization, so they tie to its footprint.

**Asserted by:** `authority`. A certificate authority checked the organization before it put its name in the certificate.

**Guards:**

- A certificate covering more distinct apex domains than the hub limit for certificate names is treated as shared or CDN infrastructure (many tenants on one certificate), not shared ownership, and is skipped.
- A privacy-proxy or placeholder subject organization is excluded.
- A certificate a server presented, or one a domain's own record points to, counts only when its chain was verified against the public certificate authorities: anyone can make a certificate that names any organization and any domains. A certificate from a transparency log was issued by an authority.

**Can still mislead when:**

- A hosting or SaaS provider can name itself as the subject organization on certificates it issues for customer domains.
- A domain-validated certificate carries no verified organization and does not produce this signal.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="shared-name-server"></a>
## Shared name server

`shared-name-server`: supporting infrastructure signal, weight 0.65 (confidence 65).

**Finds:** Another registered domain served by the same authoritative name server as one of the organization's own domains.

**Why it counts:** A private or vanity name server operated by one organization serves only that organization's domains, so sharing it is evidence of common control. It is supporting rather than strong because a small hosting provider's shared name server can serve unrelated customers.

**Asserted by:** `candidate`. The other domain's delegation names the name servers the organization uses.

**Observation:** `name-server-records`, the record [Same DNS provider delegation set](#dns-provider-delegation-set), [Name server run by the organization](#name-server-own-domain) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A name server inside the organization's own domains gives the strong name-server-own-domain signal instead.
- A name server serving more distinct apex domains than the hub limit for name servers is treated as shared or provider infrastructure and is skipped.
- Only name servers reached from the organization's own domain records are used as anchors.

**Can still mislead when:**

- Managed DNS and small hosting providers run name servers shared by many unrelated customers.
- A registrar's default name servers are shared across its whole customer base.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="allowed-origin"></a>
## Allowed cross-origin by the organization's site

`allowed-origin`: supporting web signal, weight 0.55 (confidence 55).

**Finds:** Another registered domain that a web service on one of the organization's own hosts names in its CORS Access-Control-Allow-Origin or CSP frame-ancestors header, letting that domain call or embed it, or that the host's cross-domain policy file (crossdomain.xml, clientaccesspolicy.xml) lets load its content.

**Why it counts:** Sites usually let their own sister sites (an application portal, a student system, a regional site) call their APIs or frame their pages, and they name them one by one. It is supporting rather than strong because partners and vendors are allowed the same way.

**Asserted by:** `subject`. The organization's own web service names the other origin in its response headers.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only services on the organization's own hosts are read; a cross-domain policy file served by a host that is an alias into another registered domain (a SaaS platform's) is skipped.
- Only named origins count: a wildcard (*) or 'null' names no domain, and a policy file's leading *. is dropped.
- Never expands scope on its own.

**Can still mislead when:**

- A partner, payment provider or embedding vendor is allowed exactly like a sister site.
- Some frameworks echo back whatever origin asked, so the header names the prober's origin rather than a chosen one; Amass's probes send no Origin header.
- A cross-domain policy file is often left from a retired Flash or Silverlight application and names domains the organization no longer uses.

<a id="shared-app-association"></a>
## Declares the same app from the organization's namespace

`shared-app-association`: strong identity signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose Digital Asset Links file (/.well-known/assetlinks.json) or apple-app-site-association file declares the same mobile app as one of the organization's own hosts, when the app's ID is in one of the organization's own namespaces: its reverse-DNS prefix names one of the organization's registered domains (edu.example.app for example.edu).

**Why it counts:** A site declares an app so that the app may open its links or use its saved sign-ins, and the platform only honors the declaration when the app declares the site back. An app named in the organization's own namespace is the organization's, so two domains declaring it serve one publisher.

**Asserted by:** `candidate`. The other domain's own association file declares the organization's app.

**Observation:** `app-association-file`, the record [Declares the same app from another namespace](#shared-vendor-app), [Declares an app from the same developer account](#shared-app-publisher) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only the files of the organization's own hosts are read, and only from their default HTTPS origin.
- A host that is an alias (CNAME) into another registered domain, such as a SaaS platform's vanity name, serves the platform's file, not the organization's, and is skipped.
- An app in another namespace, such as a SaaS vendor's app every customer declares, counts only as shared-vendor-app.
- An app declared by more than 25 registered domains is treated as a platform's, not an owner's, and skipped.

**Can still mislead when:**

- A file copied from another site can keep that site's apps.
- An organization can let a partner's site open its app.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="shared-vendor-app"></a>
## Declares the same app from another namespace

`shared-vendor-app`: supporting identity signal, weight 0.30 (confidence 30).

**Finds:** Another registered domain whose app-association files declare the same mobile app as one of the organization's own hosts, when the app's ID is not in one of the organization's namespaces, such as a SaaS vendor's app (a learning platform's or a portal's).

**Why it counts:** A white-label app built for one customer (a vendor's namespace with the customer's name) can still tie two of that customer's domains together, but most apps in another namespace are a vendor's, declared by every customer of the platform.

**Asserted by:** `candidate`. The other domain's own association file declares the app.

**Observation:** `app-association-file`, the record [Declares the same app from the organization's namespace](#shared-app-association), [Declares an app from the same developer account](#shared-app-publisher) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only the files of the organization's own hosts are read, and only from their default HTTPS origin.
- A host that is an alias (CNAME) into another registered domain, such as a SaaS platform's vanity name, serves the platform's file, not the organization's, and is skipped.
- An app declared by more than 25 registered domains is treated as a platform's and skipped.
- Never expands scope on its own.

**Can still mislead when:**

- Every customer of a SaaS platform declares the platform's apps, so two customers share them by using the same vendor.
- The organization's own reverse proxy can pass a vendor's file through under its name.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="shared-app-publisher"></a>
## Declares an app from the same developer account

`shared-app-publisher`: supporting identity signal, weight 0.50 (confidence 50).

**Finds:** Another registered domain whose app-association files declare an app signed with the same Android signing certificate, or published under the same Apple developer team ID, as an app one of the organization's own hosts declares, even when the apps differ.

**Why it counts:** The signing certificate and the team ID belong to the developer account that publishes the apps, so domains declaring different apps from one account usually belong to the same publisher. It is supporting because an agency can publish its clients' apps from its own account.

**Asserted by:** `candidate`. The other domain's own association file declares an app from the same developer account.

**Observation:** `app-association-file`, the record [Declares the same app from the organization's namespace](#shared-app-association), [Declares the same app from another namespace](#shared-vendor-app) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only the files of the organization's own hosts are read, and only from their default HTTPS origin.
- A host that is an alias (CNAME) into another registered domain, such as a SaaS platform's vanity name, serves the platform's file, not the organization's, and is skipped.
- A certificate or team ID declared by more than 25 registered domains is skipped.

**Can still mislead when:**

- A development agency or app-building platform can sign many clients' apps with one certificate or publish them under one team.
- An app sold to another company can keep its original signing certificate.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="shared-sign-in"></a>
## Shares saved sign-ins with the organization's site

`shared-sign-in`: strong identity signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose site the Digital Asset Links file (/.well-known/assetlinks.json) on one of the organization's own hosts grants delegate_permission/common.get_login_creds, letting password managers offer the credentials saved for one site on the other.

**Why it counts:** A site grants this permission only to sites that sign in with the same accounts, which in practice means the sites its owner runs under other domain names (a country domain, a renamed brand, a separate sign-in domain). Sharing a user's passwords with a site run by someone else would hand that party the user's credentials.

**Asserted by:** `subject`. The asset-links file on the organization's own host names the other site.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only the files of the organization's own hosts are read, and only from their default HTTPS origin.
- A host that is an alias (CNAME) into another registered domain, such as a SaaS platform's vanity name, serves the platform's file, not the organization's, and is skipped.
- Only web targets granted get_login_creds count; a site granted only link handling (handle_all_urls) is not read.

**Can still mislead when:**

- A file copied from another site can keep that site's statements.
- A brand sold to another company can stay in the file until someone removes it.

<a id="shared-ads-seller"></a>
## Shared DIRECT ad seller account

`shared-ads-seller`: strong identity signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose ads.txt or app-ads.txt lists, as DIRECT, the same advertising seller account (an ad system and account ID, such as a Google AdSense publisher ID) as one of the organization's own domains.

**Why it counts:** A DIRECT line names an ad account the publisher controls itself and is paid through, so it is as specific to its owner as an analytics property: the domains that list it are run by the same publisher.

**Asserted by:** `candidate`. The other domain's own ads.txt lists the organization's seller account.

**Observation:** `ads-txt-file`, the record [Names the organization as its owner in ads.txt](#ads-owned-by) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only DIRECT lines count; RESELLER lines name the companies that sell on the publisher's behalf.
- An account the ad system's sellers.json lists as an INTERMEDIARY (a sales house) is skipped.
- An account listed by more than 25 registered domains is treated as a network's, not an owner's, and skipped.

**Can still mislead when:**

- A sales house or agency can list its own account as DIRECT on the sites it manages.
- A copied ads.txt can keep a former owner's accounts.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="ads-seller-domain"></a>
## Domain an ad system gives for the organization's seller account

`ads-seller-domain`: supporting identity signal, weight 0.50 (confidence 50).

**Finds:** The domain an ad system's sellers.json gives as the business domain of the seller behind one of the organization's DIRECT ad accounts, when it is another domain.

**Why it counts:** sellers.json names the business behind each account, by name and domain, as the ad system knows it from paying it. A different domain there is usually the publisher's corporate site. It is supporting because the seller can be a parent, an agency or a sales house that the ad system lists as a publisher.

**Asserted by:** `authority`. The ad system's own sellers.json names the business behind the account.

**Observation:** `own-ads-txt-file`, the record [Owner domain named in the organization's ads.txt](#ads-owner-domain) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Accounts the ad system lists as INTERMEDIARY or keeps confidential are skipped.
- The ad system's own domain is skipped.
- It counts once with the owner domain the same ads.txt names (ads-owner-domain): a sales house that runs a site's ads is usually both its OWNERDOMAIN and the seller behind its accounts, so the two are one finding.
- Never expands scope on its own.

**Can still mislead when:**

- An agency that manages a site's ads can be the seller of record.
- A parent company's domain can be listed for its brands' accounts.

<a id="ads-owner-domain"></a>
## Owner domain named in the organization's ads.txt

`ads-owner-domain`: supporting declaration signal, weight 0.50 (confidence 50).

**Finds:** The business domain of the site's owner that one of the organization's own ads.txt or app-ads.txt files names in its OWNERDOMAIN variable, when it is another domain.

**Why it counts:** Only a site's operator can publish its ads.txt, and OWNERDOMAIN is where the operator names the business domain of the company that owns the site, for ad buyers to check the seller's identity. It is supporting because the owner can be a parent or holding company that is a separate organization, and a copied file can keep another owner's value.

**Asserted by:** `subject`. The organization's own ads.txt names the domain.

**Observation:** `own-ads-txt-file`, the record [Domain an ad system gives for the organization's seller account](#ads-seller-domain) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only the organization's own domains' files are read.
- It counts once with the seller domains the ad systems give for the same file's accounts (ads-seller-domain): a sales house that runs a site's ads is usually both.
- Never expands scope on its own.

**Can still mislead when:**

- A parent company's domain names the owner of a brand that is run as a separate organization.
- A sales house or media-rights company that runs a site's ads (a college athletics site's, say) can name itself as OWNERDOMAIN.
- An ads.txt template copied from another site can keep its OWNERDOMAIN.

<a id="ads-owned-by"></a>
## Names the organization as its owner in ads.txt

`ads-owned-by`: supporting declaration signal, weight 0.50 (confidence 50).

**Finds:** Another registered domain whose ads.txt or app-ads.txt names one of the organization's own domains in its OWNERDOMAIN variable, as the business domain of the company that owns the site.

**Why it counts:** OWNERDOMAIN is the site operator's own statement of who owns the site, for ad buyers to check. A site that names the organization's domain there is usually one of its brands or properties. It is supporting because any site can write any domain there: ad-fraud sites spoof well-known owners, and nothing but the buyers' own checks against sellers.json holds it to the truth.

**Asserted by:** `candidate`. The other domain's own ads.txt names the organization's domain as its owner's.

**Observation:** `ads-txt-file`, the record [Shared DIRECT ad seller account](#shared-ads-seller) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only files Amass has read are seen, so the signal confirms domains found by other evidence more often than it discovers new ones.
- Never expands scope on its own.

**Can still mislead when:**

- A spoofing site names a well-known owner to sell its ad space at a better price.
- A former brand can keep naming its old owner after a sale.

<a id="package-publisher-site"></a>
## Publisher site of the organization's verified Maven group

`package-publisher-site`: strong declaration signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain a package in the organization's Maven Central group names as its publisher's organization URL, where the group is the reverse of one of the organization's own domains.

**Why it counts:** Maven Central lets a publisher use a groupId only after proving, with a DNS TXT record, that it controls the domain the groupId names. A package in that group names its publisher's organization in its POM, so the site it names there is the organization's own declaration of its site.

**Asserted by:** `subject`. A package in the organization's verified group names the site.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only groups named for one of the organization's own domains count.
- Only the POM's organization URL counts; its project and repository URLs are the supporting package-website signal.
- URLs on registries, documentation and code hosts, and cloud providers' hosting domains are never stored.

**Can still mislead when:**

- A POM copied from a parent project or a template can keep another organization's URL.
- A group handed to a spun-off project can keep naming the former parent.

<a id="package-website"></a>
## Named by the organization's published packages

`package-website`: supporting declaration signal, weight 0.50 (confidence 50).

**Finds:** Another registered domain one of the organization's packages names as its homepage, project page or repository: a package in a Maven group named for one of the organization's domains, or an npm package maintained from an address at one.

**Why it counts:** A package's homepage and project pages are usually its publisher's sites. It is supporting because a package can point to a community site, a hosted documentation service or a partner's product page.

**Asserted by:** `subject`. The organization's own package names the site.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only namespaces tied to one of the organization's domains count: a Maven group named for it, or an npm namespace with a maintainer address at it.
- URLs on registries, documentation and code hosts, and cloud providers' hosting domains are never stored.
- Never expands scope on its own.

**Can still mislead when:**

- An open-source project can live on its own community domain that no organization owns.
- A maintainer can keep a work address on a personal project.

<a id="soa-mailbox-own-domain"></a>
## SOA administrator mailbox at the organization's domain

`soa-mailbox-own-domain`: strong dns signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose SOA record names, as its zone administrator (RNAME), a mailbox at one of the organization's own domains that one of the organization's zones also names.

**Why it counts:** A zone's SOA record names the mailbox of the person responsible for it. A zone whose administrator is a mailbox at the organization's own domain, the same one its own zones list, is run by the organization's DNS staff.

**Asserted by:** `candidate`. The other domain's zone names a mailbox at the organization's domain.

**Observation:** `soa-record`, the record [Shared SOA administrator mailbox](#shared-soa-mailbox) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- The mailbox must be at one of the organization's own registered domains or a name below one.
- A DNS host's default mailbox is skipped: a managed-DNS provider's, or one at the registered domain of a primary name server outside the organization.
- A mailbox that more domains list than the hub limit for SOA mailboxes is skipped.

**Can still mislead when:**

- A zone copied from the organization's template can keep its mailbox after the domain changes hands.
- An agency running DNS for a client may list the client's mailbox in zones of its own.

<a id="shared-soa-mailbox"></a>
## Shared SOA administrator mailbox

`shared-soa-mailbox`: supporting dns signal, weight 0.50 (confidence 50).

**Finds:** Another registered domain whose SOA record names the same zone administrator mailbox (RNAME) as one of the organization's zones, when that mailbox is outside the organization's domains.

**Why it counts:** The same administrator mailbox in two zones points to one administrator. It is supporting rather than strong for an outside mailbox: a web agency, registrar or IT contractor administers many clients' zones from its own mailbox.

**Asserted by:** `candidate`. The other domain's zone names the administrator mailbox one of the organization's zones names.

**Observation:** `soa-record`, the record [SOA administrator mailbox at the organization's domain](#soa-mailbox-own-domain) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A DNS host's default mailbox is skipped.
- A mailbox that more domains list than the hub limit for SOA mailboxes is skipped.
- Never expands scope on its own.

**Can still mislead when:**

- An agency or contractor administers unrelated clients' zones from one mailbox.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="name-server-own-domain"></a>
## Name server run by the organization

`name-server-own-domain`: strong dns signal, weight 0.75 (confidence 75).

**Finds:** Another registered domain served by a name server that is a host inside one of the organization's own domains (ns1.example.com serving example-labs.org), the same server one of the organization's domains uses.

**Why it counts:** An organization that runs its own name servers hosts its own zones on them. A domain delegated to a name server inside the organization's namespace is served by the organization's DNS, which it rarely does for anyone else.

**Asserted by:** `candidate`. The other domain's delegation names a server in the organization's domain; whether that server answers for it is not checked.

**Observation:** `name-server-records`, the record [Same DNS provider delegation set](#dns-provider-delegation-set), [Shared name server](#shared-name-server) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- The name server must be one of the organization's own registered domains or a name below one.
- A name server more domains use than the hub limit for name servers is skipped.
- A managed-DNS provider's name server is never used.

**Can still mislead when:**

- A university or ISP running DNS for affiliated or customer organizations serves their zones from its own servers.
- A delegation can outlive a domain's sale until the new owner moves it.

<a id="mx-own-domain"></a>
## Mail exchanger run by the organization

`mx-own-domain`: strong dns signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose mail is handled by a mail exchanger that is a host inside one of the organization's own domains, the same one one of the organization's domains uses.

**Why it counts:** A domain whose mail goes to the organization's own mail server receives its mail at the organization, which an organization does for its own domains and rarely for others.

**Asserted by:** `candidate`. The other domain's MX record names a host in the organization's domain.

**Observation:** `mx-records`, the record [Shared mail exchanger](#shared-mx) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- The mail exchanger must be one of the organization's own registered domains or a name below one.
- A mail exchanger more than 25 domains use is skipped.
- A known mail provider's exchanger is never used.

**Can still mislead when:**

- An organization can relay mail for affiliated organizations or customers through its own servers.

<a id="spf-authorizes-exclusive"></a>
## Sends all its mail through the organization

`spf-authorizes-exclusive`: strong dns signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose SPF record authorizes only names inside the organization's own domains to send its mail, when at most 5 domains authorize the organization's domain.

**Why it counts:** A domain that sends all of its mail through the organization, and through no one else, is the organization's: an outside sender would list its own servers or its other providers too.

**Asserted by:** `candidate`. The other domain's SPF record names the organization's domain.

**Observation:** `spf-record`, the record [Email authentication delegated to the organization](#spf-authorizes) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Every name and address range the domain's SPF record authorizes must be inside the organization's domains.
- At most 5 domains may authorize the organization's domain; an email or IT provider is authorized by many.
- A known mail-policy provider's domain is never used.

**Can still mislead when:**

- When the organization is itself an email, hosting or IT provider, a small client can send only through it.

<a id="shared-mx"></a>
## Shared mail exchanger

`shared-mx`: supporting infrastructure signal, weight 0.60 (confidence 60).

**Finds:** Another registered domain whose mail is handled by the same mail exchanger (MX host) as one of the organization's own domains.

**Why it counts:** A mail exchanger an organization runs for its own mail serves only that organization's domains, so two apex domains pointing their MX at the same host are evidence of common control. It is supporting rather than strong because a mail provider's exchanger is shared by many unrelated customers; in OAM an MX record is the same shape as a name-server record (an apex FQDN pointing to a server FQDN), so this mirrors the shared-name-server signal.

**Asserted by:** `candidate`. The other domain's MX records name the mail hosts the organization uses.

**Observation:** `mx-records`, the record [Mail exchanger run by the organization](#mx-own-domain) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A mail exchanger inside the organization's own domains gives the strong mx-own-domain signal instead.
- A mail exchanger serving more distinct apex domains than the lens cap is treated as a shared mail provider (Google Workspace, Microsoft 365, Proofpoint and the like) and is skipped, not scored.
- Only mail exchangers reached from the organization's own domains are used as anchors.

**Can still mislead when:**

- Managed mail providers and SaaS email gateways are the MX for many unrelated customers.
- A parent company can run one mail system for legally separate subsidiaries.

**Hub limit:** 25, fixed.

<a id="dmarc-reports-to"></a>
## DMARC reports to the organization

`dmarc-reports-to`: strong infrastructure signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose DMARC record sends its aggregate or forensic reports (rua/ruf) to a domain the organization owns.

**Why it counts:** A domain's DMARC record names where its mail-authentication reports are sent. Pointing them at a domain the organization controls is a deliberate administrative act: that organization's mail team collects and acts on the reports, so the two domains are administered together. The reporting address is derived from the published DMARC TXT record, which is kept as evidence.

**Asserted by:** `candidate`. The other domain's DMARC record names a mailbox at the organization's domain; whether the destination accepts its reports is not checked.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A reporting domain referenced by more distinct apex domains than the lens cap is a shared DMARC processor (dmarcian, Valimail and the like), not common ownership, and is skipped, not scored.
- A reporting domain a known mail-policy provider operates is skipped regardless of how many referencing domains are in the database.
- Only the organization's own domains are used as the reporting anchor. For a domain another signal already found, a reporting address at a name below one of them counts as well; it proposes no domain.

**Can still mislead when:**

- A managed DMARC service receives many unrelated customers' reports at its own domain.
- An external reporting destination requires the destination to authorize it, which this signal does not yet verify.

**Hub limit:** 25, fixed.

<a id="official-website"></a>
## Official website

`official-website`: strong identity signal, weight 0.80 (confidence 80).

**Finds:** A domain the organization publishes as its own website (Organization --website--> URL --domain--> FQDN): the front page of a site, for example recorded by the Wikidata official-website collector or as the home page of a college's IPEDS record.

**Why it counts:** An official website recorded for an organization is a curated, third-party-asserted claim that the organization owns that domain, so it is the strongest of the current horizontal signals.

**Asserted by:** `public`. The website is named by a public knowledge base that anyone can edit.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only a website edge on the subject organization itself is used.
- The apex (registered domain) of the website host is taken, not the full host name.
- Only a site's front page counts (no path, or a language root such as /en/); a page deep in a site, or one a source marks as an office's page (website_page), is the weaker website-page signal.
- A host of a web service that hosts pages for many organizations (shared_web_services.json) never counts.
- A host that more organizations than the hub limit list as their website is a shared service and never counts.

**Can still mislead when:**

- A curated source can record a campaign or microsite domain hosted by a third party as an official website.
- An out-of-date record can name a domain the organization no longer controls.

**Hub limit:** 5, fixed.

<a id="website-page"></a>
## A page the organization lists

`website-page`: supporting identity signal, weight 0.30 (confidence 30).

**Finds:** Another registered domain holding a page the organization lists as one of its websites that is not a site's front page (Organization --website--> URL --domain--> FQDN): a page deep in a site, or an office's page a source marks as such (the admissions, financial aid, athletics or other offices' pages of a college's IPEDS record).

**Why it counts:** An organization lists the pages of its offices, some on domains of their own (an athletics site), but also pages that services it uses host for it (a hosted net price calculator or application portal), so a listed page corroborates a domain other signals found and never finds one alone.

**Asserted by:** `public`. A directory or knowledge base lists the page as the organization's; the domain may belong to a service the organization uses.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- It only adds to a domain another signal found; it never makes a candidate.
- A host of a web service that hosts pages for many organizations (shared_web_services.json) never counts.
- A host that more organizations than the hub limit list as their website is a shared service and never counts.

**Can still mislead when:**

- A page hosted for the organization by a service it uses (a calculator, a portal, a ticketing or donation site) sits on the service's domain, not the organization's.
- An out-of-date record can name a page that has moved.

**Hub limit:** 5, fixed.

<a id="shared-identity-tenant"></a>
## Shared identity tenant

`shared-identity-tenant`: strong identity signal, weight 0.75 (confidence 75).

**Finds:** Another registered domain whose identity tenant is the same as one of the organization's domains': the same Microsoft Entra tenant GUID, or the same Okta organization, read from the provider's own metadata (FQDN --account_id--> Identifier of a tenant type).

**Why it counts:** An identity tenant is one organization's user directory. Adding a domain to an Entra tenant requires proving control of it with a DNS record, and an Okta organization is a single customer account, so two domains on one tenant are almost always run by the same organization.

**Asserted by:** `authority`. The identity provider had control of the domain proved before it joined the tenant.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A tenant shared by more registered domains than the hub limit for identity tenants is skipped: a managed service provider's or a provider's shared tenant.
- The organization's own domains are not candidates.

**Can still mislead when:**

- A managed service provider can run several clients' domains in its own tenant.
- After an acquisition, a parent's tenant can hold the domains of a company that was later sold.

**Hub limit:** 25 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="shared-verification-token"></a>
## Shared site-verification token

`shared-verification-token`: strong dns signal, weight 0.65 (confidence 65).

**Finds:** Another registered domain that publishes the same site-verification TXT record, token and all, as one of the organization's apex domains (FQDN --account_id--> Identifier of type domain_verification), for a vendor whose verification record Amass recognizes. Only tokens of at least 16 letters and digits are kept.

**Why it counts:** A vendor that verifies domain control with a TXT record either issues a fresh token for each domain, so no two domains share one, or issues one token per customer account, so every domain that account verified carries the same value. Two domains with the same token were verified by one account, which is strong evidence of common control.

**Asserted by:** `candidate`. The other domain's zone publishes the token, which anyone can copy from the organization's DNS.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only records starting with a recognized vendor's verification prefix count, and only tokens of at least 16 letters and digits, so a short or documented example value is not one.
- A token published by more registered domains than the hub limit is skipped: an agency's or a provider's account.
- The organization's own domains are not candidates.

**Can still mislead when:**

- An agency or managed service provider verifies its clients' domains in its own account.
- After a sale, a domain can keep a former owner's verification record.

**Hub limit:** 10 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="shared-acme-account"></a>
## Shared certificate-authority account

`shared-acme-account`: strong dns signal, weight 0.70 (confidence 70).

**Finds:** Another registered domain whose CAA policy binds certificate issuance to the same ACME account (the accounturi parameter of an issue or issuewild record, RFC 8657) as one of the organization's apex domains (FQDN --account_id--> Identifier of type acme_account).

**Why it counts:** An ACME account belongs to whoever holds its key, and a CAA record naming the account lets only that holder obtain certificates for the domain. Two domains restricted to one account have their certificates issued to one operator, which is strong evidence of common control.

**Asserted by:** `candidate`. The other domain's zone names the account, which anyone can copy from the organization's DNS, though doing so gives them no certificate.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only an https account URI in an issue or issuewild record counts.
- An account named by more registered domains than the hub limit is skipped: a hosting provider's account issuing for its customers.
- The organization's own domains are not candidates.

**Can still mislead when:**

- A hosting or managed-certificate provider can bind its customers' domains to its own account.

**Hub limit:** 10 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="shared-service-account"></a>
## Shared mail, DMARC or status page account

`shared-service-account`: strong dns signal, weight 0.65 (confidence 65).

**Finds:** Another registered domain whose DNS names the same customer account at a mail, DMARC reporting or status page service as one of the organization's apex domains: a CNAME target (such as a Statuspage page code), an SPF include or a DMARC reporting mailbox that the service issues to one customer (dns_accounts.json), stored as FQDN --account_id--> Identifier of type service_account.

**Why it counts:** A mail, DMARC or status page service gives each customer account its own sending host, include, reporting mailbox or page, and a domain names it only after the account's holder sets the domain up there. Two domains naming one account are run from one account, which is strong evidence of common control.

**Asserted by:** `candidate`. The other domain's zone names the account, which anyone can copy from the organization's DNS.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only values a recognized service issues to one customer count (dns_accounts.json); a service's shared hosts and generic mailboxes are not accounts.
- An account named by more registered domains than the hub limit is skipped: an agency's or a reseller's account.
- The organization's own domains are not candidates.

**Can still mislead when:**

- A marketing agency or managed service provider sends or receives reports for its clients from its own account.

**Hub limit:** 10 until the database holds enough values of this kind to derive its own (internal/semantics/hubs.json; `options.hubs.derive`).

<a id="shared-signing-certificate"></a>
## Shared federation signing certificate

`shared-signing-certificate`: strong identity signal, weight 0.70 (confidence 70).

**Finds:** A registered domain whose federation server, or the federation server its users sign in at, signs tokens with the same certificate as a federation server inside the organization's domains (FQDN --identity_provider--> FQDN --signing_certificate--> TLSCertificate).

**Why it counts:** A token-signing certificate belongs to one federation farm (an AD FS deployment, for example): whoever signs with it holds its private key, so two sign-in hosts sharing it are one identity system.

**Asserted by:** `candidate`. The other domain's federation metadata lists the certificate; no signature made with it is checked.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only federation servers inside the organization's own domains are compared; a hosted identity provider's tenant hosts are never asked for signing certificates.
- A certificate on more federation servers than the hub limit is skipped.
- The organization's own domains are not candidates.

**Can still mislead when:**

- An outsourced identity service can sign several customers' tokens with one certificate.

**Hub limit:** 10, fixed.

<a id="reverse-dns-own-network"></a>
## Named in the reverse DNS of the organization's network

`reverse-dns-own-network`: supporting dns signal, weight 0.50 (confidence 50).

**Finds:** A registered domain that the PTR record of an address inside a netblock registered to the organization names (Netblock --contains--> IPAddress --ptr_record--> FQDN --dns_record PTR--> FQDN), when the named host's own address record does not point back at that address, or was not read.

**Why it counts:** The holder of a netblock controls its reverse DNS zone, so a PTR record there is the organization's own statement of what one of its addresses is called. An organization that renamed itself, or runs a second name, keeps hosts of both names in one network. It is supporting rather than strong because the statement is the organization's alone: nobody who controls the named domain has confirmed it.

**Asserted by:** `subject`. The reverse zone of the organization's own netblock names the host.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only netblocks whose registration names the organization as registrant are read; netblocks it announces, or that a routing registry lists, are not.
- A netblock whose reverse DNS names more registered domains than the hub limit is skipped: an access or hosting provider's.
- The organization's own domains are not candidates.
- Never expands scope on its own.

**Can still mislead when:**

- A university or enterprise hosts a partner's, tenant's or vendor's server in its address space and names it in reverse DNS.
- A PTR record left behind names a domain the organization gave up.

**Hub limit:** 10, fixed.

<a id="host-in-own-network"></a>
## Host inside the organization's network, confirmed both ways

`host-in-own-network`: strong dns signal, weight 0.80 (confidence 80).

**Finds:** A registered domain with a host that the PTR record of an address inside a netblock registered to the organization names, and whose own address record points back at that address (forward-confirmed reverse DNS: FQDN --dns_record PTR--> FQDN --dns_record--> IPAddress).

**Why it counts:** Two parties have to agree. The organization, which controls the reverse zone of its netblock, names the host; and whoever controls the domain's zone points the host at the organization's address. A domain run from inside the organization's own registered address space, and named there by the organization, is operated by it.

**Asserted by:** `mutual`. The reverse zone of the organization's netblock names the host, and the domain's own zone points the host back at the same address.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only netblocks whose registration names the organization as registrant are read; netblocks it announces, or that a routing registry lists, are not.
- The address record must point at the same address the PTR record is for.
- A netblock whose reverse DNS names more registered domains than the hub limit is skipped: an access or hosting provider's.
- The organization's own domains are not candidates.

**Can still mislead when:**

- An organization hosts a tenant, a partner or an entity it spun off inside its own network, and both keep their records.
- A netblock registered to a parent body is used by member institutions that are separate organizations.

**Hub limit:** 10, fixed.

<a id="zone-on-own-name-server"></a>
## Zone answered by the organization's name server

`zone-on-own-name-server`: strong dns signal, weight 0.85 (confidence 85).

**Finds:** A registered domain another signal already ties to the organization, whose zone a name server inside one of the organization's own domains answers for with authority: asked directly for the domain's SOA record, without recursion, the server returned it with the authoritative flag set. The domain's own NS record names that server (FQDN --dns_record NS--> FQDN), and the answer is kept on the domain's name as the property zone_answered_by.

**Why it counts:** Anyone can delegate a domain to someone else's name servers; only the servers' operator can make them answer for it. A server that answers for a zone with authority holds the zone, which its operator created. When that server is the organization's own, the organization runs the domain's DNS. Two parties agree: the domain names the server, and the server answers for the domain.

**Asserted by:** `mutual`. The domain's delegation names the organization's name server, and that server itself answers for the domain's zone with authority.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Never proposes a domain: it is added only to a domain another signal found, while it is examined.
- The name server must be inside one of the organization's own domains, and the domain's own NS record must name it.
- The answer must come from the server itself, asked directly, with the authoritative flag and the domain's SOA record; an answer through a resolver, a refusal or a recursive answer does not count.
- The server is asked only when it is in the run's scope.

**Can still mislead when:**

- A university, an ISP or an agency that runs DNS for affiliated or customer organizations answers for their zones from its own servers.
- A zone left on the organization's servers after the domain was sold answers until someone removes it.

<a id="dmarc-reports-accepted"></a>
## DMARC reports accepted by the organization's domain

`dmarc-reports-accepted`: strong infrastructure signal, weight 0.85 (confidence 85).

**Finds:** A registered domain another signal already ties to the organization, whose DMARC record sends its reports to a domain the organization owns, when that domain publishes the record that accepts them: a TXT record beginning v=DMARC1 at <the domain>._report._dmarc.<the organization's domain> (RFC 7489, section 7.1). The acceptance is kept on the domain's name as the property dmarc_reports_accepted_by, beside its reference to the receiving domain (FQDN --reports_to--> FQDN).

**Why it counts:** A domain can point its DMARC reports anywhere, so the reference alone is the domain's own word. The standard has the receiver say whether it wants them: a receiver that publishes the acceptance record for one sender has agreed, in its own zone, to take that sender's reports, which an organization does for its own domains. Two parties agree: the domain names the organization's domain, and the organization's zone names the domain.

**Asserted by:** `mutual`. The domain's DMARC record names the organization's domain, and the organization's own zone publishes the record that accepts that domain's reports.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Never proposes a domain: it is added only to a domain another signal found, while it is examined or when its DMARC record is read.
- The receiving domain must be one of the organization's own, and the domain's own DMARC record must name it.
- A wildcard acceptance, which takes every sender's reports, does not count: a made-up sender is asked for too, and an answer for it discards the confirmation.
- The record must begin with v=DMARC1.

**Can still mislead when:**

- An organization that receives DMARC reports for others, as a service or for partners, accepts each of them by name.
- An acceptance record left in the organization's zone after the domain was sold.

<a id="resolves-into-own-network"></a>
## Resolves into the organization's network

`resolves-into-own-network`: supporting dns signal, weight 0.30 (confidence 30).

**Finds:** A registered domain another signal already ties to the organization, whose own name or a stored host under it has an address record to an address inside a netblock registered to the organization (FQDN --dns_record--> IPAddress, with the address in the netblock's range or linked by Netblock --contains--> IPAddress).

**Why it counts:** An organization runs its own sites from its own address space, so a candidate that resolves there is more likely the organization's than one that does not. It only corroborates: whoever controls the candidate's zone says so alone, a name can be pointed at any address, and hosting is not ownership.

**Asserted by:** `candidate`. The candidate's own zone points the name into the organization's network, and a name can be pointed anywhere.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Never proposes a domain: it is added only to a domain another signal found.
- Never expands scope, alone or with the reverse DNS of the same network: both are supporting.
- Only netblocks whose registration names the organization as registrant are read; netblocks it announces, or that a routing registry lists, are not.
- A netblock whose reverse DNS names more registered domains than the hub limit, or that more registered domains resolve into, is skipped: an access or hosting provider's.
- Not added to a domain confirmed both ways, which counts the same address record.
- The organization's own domains are not candidates.

**Can still mislead when:**

- A university or enterprise hosts a partner's, tenant's or vendor's site in its address space.
- Anyone can point a name they control at an address of the organization.

**Hub limit:** 10, fixed.

<a id="lookalike-name"></a>
## Name that imitates the organization's domain

`lookalike-name`: negative name signal, weight 0.50 (confidence 50).

**Finds:** A candidate domain whose name imitates one of the organization's registered domains under the same suffix (one typing mistake away, the same name with a look-alike spelling such as rn for m, or the name with a lure word such as login or secure added; see lookalikes.json), when every other signal for it is asserted by the candidate alone: its pages, its DNS, its mail records.

**Why it counts:** A domain that imitates the organization's name and that only its own records tie to the organization is more likely an impersonation than a sibling: whoever registered it chose the name, and can copy the organization's pages and point records at it. It counts against the candidate: the confidence is halved and no rule or model admits the domain, which waits for a person and is listed as a possible impersonation.

**Asserted by:** `candidate`. Whoever registered the candidate chose its name.

**Guards:**

- Only imitations under the same suffix count; the same label under another suffix is common among an organization's real domains and is not one.
- A signal asserted by the organization, an authority or both sides clears it: a defensive registration is usually tied to its owner by more than its own records. A public source's word does not, since whoever registered the name can write to one.
- A domain taken as the organization's own, one in the run's scope or named with -d, is not a candidate. A registration that names the organization is the candidate's own word and clears nothing.
- The candidate is still examined: its registration and addresses are looked up, and nothing is sent to its hosts.

**Can still mislead when:**

- A defensive registration of a typo that only the candidate's own records tie to the organization so far.
- Two unrelated organizations with names one letter apart.
- A real service domain of the organization named with a lure word (acme-support) that nothing but its own records ties to it yet.

<a id="partner-redirect-name"></a>
## Redirect target named for someone else

`partner-redirect-name`: negative name signal, weight 0.50 (confidence 50).

**Finds:** A candidate domain that only the organization's own site redirecting to it ties to the organization (its only signal is The organization's site redirects to it) and whose name is not the organization's: it does not spell one of the organization's names or their initials, holds no distinctive word of them of four letters or more, and holds no label of the organization's own domains.

**Why it counts:** An organization that moves its own site usually keeps its name in the new domain, while a home page forwarded to a domain named for someone else more often sends visitors to a partner's, a program's or an affiliate's own site. It counts against the candidate: the confidence is halved and no rule or model admits the domain, which waits for a person.

**Asserted by:** `candidate`. Whoever registered the candidate chose its name.

**Guards:**

- Only a candidate with no signal but the organization's redirect gets it: any other evidence, such as the candidate's homepage naming the organization or linking back to it, a shared registrant or name server, leaves the redirect a voice of its own.
- The organization's names include its legal name, documented aliases and the names its identifiers record, so a rebrand recorded as an alias is not counted against.

**Can still mislead when:**

- An organization that rebranded to a name not yet recorded among its names.
- A campaign or product domain named for the product rather than the organization.

<a id="soa-primary-server"></a>
## Primary server of the organization's zone

`soa-primary-server`: supporting dns signal, weight 0.45 (confidence 45).

**Finds:** The registered domain of the primary name server (MNAME) that the SOA record of one of the organization's zones names (FQDN --dns_record SOA--> FQDN), when that server is outside the organization's domains.

**Why it counts:** A zone's primary server is where its owner edits it. An organization that keeps its zone on a server named under another domain usually runs that domain too, often as its earlier name. It is supporting rather than strong: the organization states it alone, and the server can belong to a DNS host or an IT contractor.

**Asserted by:** `subject`. The organization's own zone names the server.

**Goes stale:** when a record it rests on was not seen again within 60 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- A managed-DNS provider's server is skipped.
- A zone whose administrator mailbox is its DNS host's default is skipped.
- A server that more registered domains name as primary than the hub limit is skipped.
- Never expands scope on its own.

**Can still mislead when:**

- A DNS host or contractor that is not in the provider list runs the primary server for unrelated customers.

**Hub limit:** 10, fixed.

<a id="profile-website"></a>
## Linked from the organization's verified platform profile

`profile-website`: supporting declaration signal, weight 0.40 (confidence 40).

**Finds:** Another registered domain that a platform profile linked to the organization (a social media profile, a link page) names among its links (Account --website--> URL).

**Why it counts:** A profile is linked to an organization only once something ties it there, such as a handle that proves one of its domains, and the sites it links are usually the organization's own. It is supporting because a profile also links partners, events, campaigns and the services it uses.

**Asserted by:** `subject`. The links are taken only from a profile proved to be the organization's: its handle is a domain the platform verified, or a page of the organization links to it. What such a profile lists as its sites is the organization's own word. A profile that is not proved is kept as a lead, and none of its links are read.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only profiles linked to the organization count, so a lead someone else may hold never does.
- Other platforms' profiles, registries, documentation and code hosts, and cloud providers' hosting domains are never counted.
- Code-host organizations and registry namespaces are read by their own signals instead.
- Never expands scope on its own.

**Can still mislead when:**

- A link page can point at a fundraiser, a ticketing site or a partner's shop.
- A profile run by an agency can link the agency's own site.

<a id="homepage-link-named"></a>
## Linked from the organization's homepage and named after it

`homepage-link-named`: supporting declaration signal, weight 0.50 (confidence 50).

**Finds:** Another registered domain that the homepage of one of the organization's domains links to, as crawled or as a web archive captured it (URL --file--> File --contains--> URL), and whose label carries that domain's label (an athletics or alumni site named after the institution).

**Why it counts:** An organization's homepage links to the sites it runs, and one named after the organization's own domain is likelier its own than a partner's or a vendor's. It is supporting because a homepage also links partners, sponsors and associations that can carry the same name.

**Asserted by:** `subject`. The organization's homepage links to the site.

**Observation:** `own-site-link`, the record [Linked from the organization's homepage, and its homepage answers](#homepage-link), [Linked from many of the organization's pages and named after it](#site-link-named) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only links on the homepage of one of the organization's own domains count, not on its other pages.
- The candidate's label must contain the own domain's label of four or more letters, so a homepage's links to social networks, vendors and sponsors are not counted.
- Shared platforms, registries, code hosts and cloud providers' hosting domains are never counted.
- Never expands scope on its own.

**Can still mislead when:**

- A homepage can link a booster club, a foundation or a local business named after the town or the institution.
- An archived homepage can be years old, from before a site changed hands.

<a id="homepage-link"></a>
## Linked from the organization's homepage, and its homepage answers

`homepage-link`: supporting declaration signal, weight 0.40 (confidence 40).

**Finds:** Another registered domain that the homepage of one of the organization's domains links to, as crawled or as a web archive captured it (URL --file--> File --contains--> URL), whose label does not carry the own domain's label: a former or differently named site, such as an athletics site under the institution's old initials. It makes a candidate only when the other domain's own homepage answers the link, linking back to the organization's site or naming it as its publisher; otherwise the domain is examined, its archived homepage read for a later search, and nothing is proposed.

**Why it counts:** An organization's homepage links to the sites it runs, whatever they are named, but also to sponsors, partners and vendors, so the link alone says little. When the other site's own homepage links back or names the organization in its copyright notice, both sides point at each other.

**Asserted by:** `subject`. The organization's homepage links to the site.

**Observation:** `own-site-link`, the record [Linked from the organization's homepage and named after it](#homepage-link-named), [Linked from many of the organization's pages and named after it](#site-link-named) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only links on the homepage of one of the organization's own domains count.
- A domain named after the own domain is counted by homepage-link-named instead.
- Shared platforms, social networks, registries, code hosts and cloud providers' hosting domains are never counted.
- A domain no other signal found counts only beside links-to-organization or page-names-organization from its own homepage.
- At most 20 such domains are examined from one search.
- Never expands scope on its own.

**Can still mislead when:**

- A sponsor, partner or vendor can link back to the organization from its own homepage.
- An archived homepage can be years old, from before a site changed hands.

<a id="site-link-named"></a>
## Linked from many of the organization's pages and named after it

`site-link-named`: supporting declaration signal, weight 0.50 (confidence 50).

**Finds:** Another registered domain that at least three crawled pages on one of the organization's domains or the names below it link to (URL --file--> File --contains--> URL), as a site-wide menu or footer does, and whose label carries that domain's label.

**Why it counts:** A site's menu and footer link the organization's other sites from every page, and one named after the organization's own domain is likelier its own than a partner's. It finds such a site when the homepage was redesigned or not crawled. It is supporting because a site-wide footer also links sponsors and associations that can carry the same name.

**Asserted by:** `subject`. The organization's own pages link to the site.

**Observation:** `own-site-link`, the record [Linked from the organization's homepage and named after it](#homepage-link-named), [Linked from the organization's homepage, and its homepage answers](#homepage-link) also reads. Of these, the strongest one found for a candidate counts.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only pages on the organization's own domain and the names below it count, at most 200 of each host and 2,000 in all.
- At least three distinct pages must link the domain; one page can link anything.
- The candidate's label must contain the own domain's label of four or more letters.
- Shared platforms, registries, code hosts and cloud providers' hosting domains are never counted.
- Reads the same links as the homepage signal, so a domain both find counts once.
- Never expands scope on its own.

**Can still mislead when:**

- A site-wide footer can link a booster club, a foundation or a local business named after the town or the institution.
- Pages crawled years apart can link a site that has since changed hands.

<a id="links-to-organization"></a>
## Its homepage links to the organization's site

`links-to-organization`: supporting declaration signal, weight 0.45 (confidence 45).

**Finds:** A candidate another signal already found whose own homepage, as crawled or as a web archive captured it, links to one of the organization's domains or a name below one (URL --file--> File --contains--> URL). The archived homepage of a candidate left for review is read while it is examined, from the archive and never from the candidate's servers.

**Why it counts:** A site the organization runs, such as an athletics, alumni or event site, links back to the organization's main site from its header or footer. Paired with the organization's own site linking to the candidate, the two sides vouch for each other. It is supporting because sponsors, partners, news sites and fan sites also link to an organization.

**Asserted by:** `candidate`. The candidate's own homepage links to the organization's site.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only corroborates a candidate another signal found; a link to the organization never makes a candidate on its own.
- Only the candidate's homepage counts, and the link must reach one of the organization's own domains or a name below one.
- Never expands scope on its own.

**Can still mislead when:**

- Booster clubs, vendors, sponsors and fan sites link to the institution they serve.
- An archived homepage can be years old, from before the site changed hands.

<a id="code-host-website"></a>
## Named by the organization's code-host organization

`code-host-website`: supporting declaration signal, weight 0.50 (confidence 50).

**Finds:** Another registered domain that a GitHub or GitLab organization tied to one of the organization's domains names as its website or as a repository's homepage (Account --website--> URL).

**Why it counts:** An organization's code-host profile and its repositories' homepages usually point at its own sites. It is supporting because a repository can point to a community site, a hosted documentation service or a partner's product page.

**Asserted by:** `subject`. The code-host account tied to the organization names the site.

**Goes stale:** when a record it rests on was not seen again within 180 days of the last time the asset it belongs to was seen. The signal then counts as supporting (`options.evidence_age` changes the window).

**Guards:**

- Only code-host organizations somebody other than the account's writer vouches for count: the platform verified one of the organization's domains for the account (GitHub's verified badge), or one of the organization's own pages links to it. An account that only names the footprint in its own profile is a lead, and nothing is read from it.
- URLs on registries, documentation and code hosts, and cloud providers' hosting domains are never counted.
- Never expands scope on its own.

**Can still mislead when:**

- An open-source project the organization hosts can live on its own community domain that no organization owns.
- A repository can be a fork-like copy whose homepage still names the original project's site.
