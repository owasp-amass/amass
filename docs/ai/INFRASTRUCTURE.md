# Infrastructure correlation

<!-- Generated from internal/semantics/infrastructure_signals.json by `amass review signals nets -format markdown`. Edit that file, not this one. -->

Infrastructure correlation associates more netblocks and autonomous systems with a target organization, so an enumeration's scope can be made more complete. Each kind of evidence is a signal, listed here with why it counts, what stops it from misfiring, and when it can still mislead. The same text is shown by `amass review signals nets`.

## How signals decide

- The scope-expansion decision scores a candidate over these signals, with privacy-proxy registrant organizations excluded and a name match never sufficient on its own; a strong signal (an RIR registration naming the organization) may widen scope, while a supporting signal alone (a prefix merely announced by the organization's AS) needs review.

| Signal | Strength | Kind | Weight | Asserted by |
| --- | --- | --- | --- | --- |
| [Shared netblock registrant organization](#ipnet-registrant-org) | strong | identity | 0.75 | authority |
| [Shared AS registrant organization](#asn-registrant-org) | strong | identity | 0.75 | authority |
| [Netblock registered to an organization of the same name](#ipnet-registrant-name) | supporting | identity | 0.30 | candidate |
| [Autonomous system registered to an organization of the same name](#asn-registrant-name) | supporting | identity | 0.30 | candidate |
| [AS operator organization in PeeringDB](#asn-peeringdb-org) | strong | identity | 0.70 | authority |
| [Netblock announced by the organization's AS](#asn-announced-netblock) | supporting | infrastructure | 0.60 | subject |
| [RPKI ROA authorizes the organization's AS](#roa-authorizes-own-asn) | strong | infrastructure | 0.75 | candidate |
| [Routing registry maintainer of the organization's netblocks](#irr-maintainer-own-origins) | strong | infrastructure | 0.70 | subject |
| [Shared routing registry maintainer](#shared-irr-maintainer) | supporting | infrastructure | 0.50 | public |
| [Mail sender declared in the organization's SPF record](#spf-declared-range) | supporting | infrastructure | 0.50 | subject |
| [Netblock announced by the organization's small AS](#small-asn-announced-netblock) | strong | infrastructure | 0.70 | subject |
| [Network named for the organization's domain](#ipnet-name-own-domain) | strong | identity | 0.70 | mutual |

## Who asserts the evidence

Each signal records who is speaking when its evidence is found. An asset can say anything about itself, so the same evidence is worth more when the other side, or a party that checks, says it too. The value is shown with each signal below. It does not change what a signal decides.

| Asserted by | Who is speaking |
| --- | --- |
| `candidate` | The asset being judged, in its own records: its DNS, its pages, its registration. |
| `subject` | The organization, in its own records and assets. |
| `authority` | A third party that checks before it records, such as a certificate authority or an address registry. |
| `public` | A third party that anyone can write to, such as a public knowledge base or a profile on a platform. It seconds the organization's word, never the candidate's. |
| `mutual` | Both sides, each confirming the other. |

<a id="ipnet-registrant-org"></a>
## Shared netblock registrant organization

`ipnet-registrant-org`: strong identity signal, weight 0.75 (confidence 75).

**Finds:** A netblock whose RIR/WHOIS registration (IPNetRecord) names the same organization as its registrant as the target's.

**Why it counts:** A Regional Internet Registry assigns an IP allocation to a specific organization and records it as the registrant of the inetnum/NetRange. When a netblock's registration names the target organization, the registry attributes that address space to it, which is direct evidence it belongs to the organization's footprint.

**Asserted by:** `authority`. An address registry records the registrant of space it assigns.

**Guards:**

- A privacy or proxy registrant organization is never an anchor: it is shared by many unrelated allocations.
- A matching organization name alone is never sufficient: the registration must also be a record in scope, share its registry contact with one, or share an address, a phone number or a mail domain with one. A registration that shares only the name is the supporting ipnet-registrant-name signal.

**Can still mislead when:**

- A hosting or transit provider is the RIR registrant for address space it sub-allocates to many customers.
- Legacy allocations can name a predecessor organization after an acquisition.

<a id="asn-registrant-org"></a>
## Shared AS registrant organization

`asn-registrant-org`: strong identity signal, weight 0.75 (confidence 75).

**Finds:** An autonomous system whose RIR/WHOIS registration (AutnumRecord) names the same organization as its registrant as the target's.

**Why it counts:** An autonomous system number is registered to one operator, recorded as the registrant of the aut-num. When an AS registration names the target organization, the registry attributes that AS to it, direct evidence the AS is part of its network.

**Asserted by:** `authority`. An address registry records the registrant of a number it assigns.

**Guards:**

- A privacy or proxy registrant organization is never an anchor.
- A matching organization name alone is never sufficient: the registration must also be a record in scope, share its registry contact with one, or share an address, a phone number or a mail domain with one. A registration that shares only the name is the supporting asn-registrant-name signal.

**Can still mislead when:**

- A parent or network operator can hold the AS registration for legally separate subsidiaries.
- Upstream providers sometimes register AS numbers on behalf of customers.

<a id="ipnet-registrant-name"></a>
## Netblock registered to an organization of the same name

`ipnet-registrant-name`: supporting identity signal, weight 0.30 (confidence 30).

**Finds:** A netblock whose RIR/WHOIS registration (IPNetRecord) names an organization with the target's name as its registrant, when that registration shares nothing else with a record in scope: no address, phone or mail domain, and not the same registry contact.

**Why it counts:** Organizations are kept one record to a name, and unrelated companies share names across countries and industries. A registry attributes the address space to an organization of that name, which may be the target or a namesake. The name is a reason to look, so the netblock is listed for review and never added to the scope by this signal.

**Asserted by:** `candidate`. The netblock's own registration gives the name; nothing in the organization's records answers it.

**Guards:**

- A privacy or proxy registrant organization is never an anchor.
- Never expands scope on its own: a registration that also shares an address, a phone number or a mail domain with a record in scope, or the same registry contact, is the stronger ipnet-registrant-org signal.

**Can still mislead when:**

- A namesake in another country holds address space of its own.
- Anyone can ask a registry to record space under a chosen organization name where the registry does not check it.

<a id="asn-registrant-name"></a>
## Autonomous system registered to an organization of the same name

`asn-registrant-name`: supporting identity signal, weight 0.30 (confidence 30).

**Finds:** An autonomous system whose RIR/WHOIS registration (AutnumRecord), or whose PeeringDB organization, names an organization with the target's name, when that record shares nothing else with a record in scope: no address, phone or mail domain, and not the same registry contact.

**Why it counts:** Organizations are kept one record to a name, and unrelated companies share names across countries and industries. A registry or PeeringDB attributes the autonomous system to an organization of that name, which may be the target or a namesake. The name is a reason to look, so the autonomous system is listed for review, and nothing it announces is counted as the target's.

**Asserted by:** `candidate`. The autonomous system's own registration gives the name; nothing in the organization's records answers it.

**Guards:**

- A privacy or proxy registrant organization is never an anchor.
- Never expands scope on its own, and the netblocks such an autonomous system announces give no signal: a record that also shares an address, a phone number or a mail domain with a record in scope, or the same registry contact, is the stronger asn-registrant-org or asn-peeringdb-org signal.

**Can still mislead when:**

- A namesake in another country runs a network of its own.
- PeeringDB organizations are named by whoever creates them.

<a id="asn-peeringdb-org"></a>
## AS operator organization in PeeringDB

`asn-peeringdb-org`: strong identity signal, weight 0.70 (confidence 70).

**Finds:** An autonomous system whose PeeringDB network record belongs to a PeeringDB organization that names the target organization (AutonomousSystem --contact--> ContactRecord --organization--> Organization). It covers the AS found in scope and the organization's other networks in PeeringDB.

**Why it counts:** PeeringDB records are kept by the networks themselves, and PeeringDB staff confirm a user's affiliation with an organization before the user may edit its networks. Every network under one PeeringDB organization is run by that operator, so one in-scope AS leads to the operator's others.

**Asserted by:** `authority`. PeeringDB confirms a person's tie to an organization before that person may edit its networks.

**Guards:**

- Only autonomous systems already reached by the enumeration start a lookup; PeeringDB is never searched by organization name.
- At most max_networks networks of one PeeringDB organization are recorded.
- A matching organization name alone is never sufficient: the record must belong to the organization the lens starts from.

**Can still mislead when:**

- A carrier or reseller can list a customer's network under its own PeeringDB organization.
- A PeeringDB organization can outlive a sale of one of its networks until the record is updated.

<a id="asn-announced-netblock"></a>
## Netblock announced by the organization's AS

`asn-announced-netblock`: supporting infrastructure signal, weight 0.60 (confidence 60).

**Finds:** A netblock announced (originated) by an autonomous system whose RIR registration names the target organization.

**Why it counts:** A prefix originated by the organization's own AS is routed by its network, corroborating that the address space is operated by it. It is supporting rather than strong because an AS routinely announces space it does not own — transit and customer routes among them — so announcement is operation, not registration. Combined with an RIR registration naming the organization (ipnet-registrant-org) it raises a netblock's confidence; announcement alone needs review.

**Asserted by:** `subject`. The organization's own autonomous system announces the netblock, and an announcement needs nobody's consent.

**Guards:**

- Counts only when the AS announces more than 32 prefixes; a smaller AS gives the strong small-asn-announced-netblock signal instead.
- Counts only for a netblock announced by an AS that is itself registered to the organization (asn-registrant-org).
- A privacy or proxy registrant organization on the AS is never an anchor.

**Can still mislead when:**

- A transit AS announces its customers' prefixes without owning them.
- Route leaks and hijacks announce prefixes the AS has no claim to.

<a id="roa-authorizes-own-asn"></a>
## RPKI ROA authorizes the organization's AS

`roa-authorizes-own-asn`: strong infrastructure signal, weight 0.75 (confidence 75).

**Finds:** A netblock that a valid RPKI Route Origin Authorization (ROA) authorizes an autonomous system registered to the target organization to announce.

**Why it counts:** Only the holder of address space can sign a ROA for it, through its Regional Internet Registry's RPKI. A ROA naming the organization's own AS is the holder's signed statement that the organization's network may route the prefix, so the netblock is operated for the organization. Unlike an announcement, which any AS can make, a ROA cannot be created by a third party.

**Asserted by:** `candidate`. The holder of the netblock signed the authorization, and nobody else can.

**Guards:**

- Counts only for a ROA naming an AS that is itself registered to the organization (asn-registrant-org).
- Only valid ROAs whose prefix and maximum length cover the netblock count.

**Can still mislead when:**

- A provider can sign a ROA for its own space naming a customer's AS (provider-assigned space): the customer operates the netblock without holding it.
- A ROA can outlive the arrangement it was made for until the holder revokes it.

<a id="irr-maintainer-own-origins"></a>
## Routing registry maintainer of the organization's netblocks

`irr-maintainer-own-origins`: strong infrastructure signal, weight 0.70 (confidence 70).

**Finds:** A netblock whose routing registry (IRR) route object is kept by the same maintainer as one of the organization's own netblocks, when every route object that maintainer keeps is originated by an autonomous system registered to the organization.

**Why it counts:** A maintainer is an account in a routing registry, and an operator files all its route objects under its own. When a maintainer keeps routes only for the organization's ASes, it is the organization's account, and every netblock it keeps is the organization's network.

**Asserted by:** `subject`. The maintainer account that files only the organization's routes filed this one; the routing registries used do not all check who holds the space.

**Guards:**

- Every origin AS among the maintainer's route objects must be registered to the organization.
- A maintainer keeping more than 100 route objects, or routes from more than 5 origin ASes, gives no signal.
- The registries' own maintainers (allocation, legacy and RPKI-generated objects) are never used.

**Can still mislead when:**

- A consultant or managed network provider can keep route objects for a single client under its own maintainer.
- Route objects are not removed when address space changes hands, so a maintainer's old routes can outlive the arrangement.

<a id="shared-irr-maintainer"></a>
## Shared routing registry maintainer

`shared-irr-maintainer`: supporting infrastructure signal, weight 0.50 (confidence 50).

**Finds:** A netblock whose routing registry (IRR) route object is kept by the same maintainer as one of the organization's own netblocks, when that maintainer also keeps routes originated by other autonomous systems.

**Why it counts:** Operators reuse one maintainer across their route objects, so a shared maintainer points to a common operator. It is supporting rather than strong when the maintainer's routes come from other ASes too: upstream providers and hosting companies keep route objects for their customers, so the maintainer shows who files the paperwork, not who runs the network.

**Asserted by:** `public`. A maintainer account that files routes for several operators filed it, in registries that do not all check who holds the space.

**Guards:**

- A maintainer keeping more than 100 route objects, or routes from more than 5 origin ASes, gives no signal.
- The registries' own maintainers are never used.
- Never expands scope on its own.

**Can still mislead when:**

- An upstream ISP or hosting provider keeps route objects for many customers under one maintainer.

<a id="spf-declared-range"></a>
## Mail sender declared in the organization's SPF record

`spf-declared-range`: supporting infrastructure signal, weight 0.50 (confidence 50).

**Finds:** A netblock that the SPF record of a domain registered to the target organization authorizes to send its mail (an ip4: or ip6: mechanism), or the stored netblock holding an address it authorizes.

**Why it counts:** An organization lists its own mail servers' addresses in its SPF record, so a declared range is often its own network. It is supporting rather than strong because SPF also lists the addresses of outside senders: marketing, ticketing and newsletter services the organization mails through.

**Asserted by:** `subject`. The SPF record of the organization's own domain names the range.

**Guards:**

- Ranges broader than a /16 (IPv4) or a /32 (IPv6), private ranges, and ranges a minus qualifier excludes are not stored.
- A netblock a cloud provider publishes as its own is skipped.
- Never expands scope on its own.

**Can still mislead when:**

- A bulk-mail or ticketing vendor's sending range is listed exactly like the organization's own.

<a id="small-asn-announced-netblock"></a>
## Netblock announced by the organization's small AS

`small-asn-announced-netblock`: strong infrastructure signal, weight 0.70 (confidence 70).

**Finds:** A netblock announced by an autonomous system registered to the target organization that announces at most 32 prefixes.

**Why it counts:** An enterprise, campus or government network announces a handful of its own prefixes; carrying other networks' routes is what transit and hosting networks do, and they announce many. A prefix originated by the organization's own small AS is routed for the organization.

**Asserted by:** `subject`. The organization's own autonomous system announces the netblock, and an announcement needs nobody's consent.

**Guards:**

- Counts only for an AS registered to the organization (asn-registrant-org).
- The AS must announce at most 32 prefixes; one announcing more gives the supporting asn-announced-netblock signal instead.

**Can still mislead when:**

- A small AS can announce a customer's or affiliate's prefix, such as a university announcing a hospital's space.
- Route leaks and hijacks announce prefixes the AS has no claim to.

<a id="ipnet-name-own-domain"></a>
## Network named for the organization's domain

`ipnet-name-own-domain`: strong identity signal, weight 0.70 (confidence 70).

**Finds:** A netblock that holds an address one of the organization's own names resolves to, whose registration's net name carries the first label of that name's registered domain as a whole word (EXISP-UTICA-01 for utica.edu); and the other networks the registry's name search finds named like it (EXISP-UTICA-*) that carry the label too.

**Why it counts:** An ISP names the networks it reassigns to a customer after the customer, and ARIN lets it hide the customer as 'Private Customer - <ISP>', so the net name is often the only part of the registration that names the organization. The organization's own name resolving into the network ties the name to it, and the ISP's other networks named the same way are its other assignments to that customer.

**Asserted by:** `mutual`. The netblock's registration names the network for the organization, and the organization's own name resolves into it.

**Guards:**

- A net name alone never counts: the first network must hold an address one of the organization's own names resolves to.
- The label must be a whole word of the net name (split at anything but letters and digits), at least 4 characters long, and not a generic word such as net, cloud, host or customer (network_names.json).
- Networks named alike come only from the registry's search for the anchored network's name prefix, and must carry the label themselves.

**Can still mislead when:**

- Two organizations can share an acronym, and an ISP serving both can name their networks alike; the address in the first network decides which organization it is.
- A network named for the organization can outlive the assignment after the customer leaves the ISP.
