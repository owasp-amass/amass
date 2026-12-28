// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"fmt"
	"math"
	"strings"
	"sync"
)

// The signal catalog's related-domain uses define the evidence that ties
// another registered (apex) domain to a target organization. The
// related-domains lens, the runtime scope-expansion decision and the
// classifier read them, so all three share one source of truth
// (ai-design-principles.md, principle 8).

// Horizontal signal IDs, as used in code and in signals.json.
const (
	SigRegistrantOrg    = "shared-registrant-org"
	SigCertSubjectOrg   = "cert-subject-org"
	SigSharedNameServer = "shared-name-server"
	// SigDNSDelegationSet is another apex delegated to the same full name
	// server set of a provider that gives each account or zone its own set.
	SigDNSDelegationSet = "dns-provider-delegation-set"
	// SigAllowedOrigin is another apex an organization's web service lets
	// call or embed it (CORS, CSP frame-ancestors).
	SigAllowedOrigin = "allowed-origin"
	// SigRedirectsIn is another apex whose web service or crawled page
	// redirects to one of the organization's hosts; SigRedirectsOut one the
	// organization's own service or page redirects to.
	SigRedirectsIn  = "web-redirect-to-organization"
	SigRedirectsOut = "organization-redirects-to"
	// SigBountyScope is another apex a bug-bounty program tied to the
	// organization lists in its scope.
	SigBountyScope = "bug-bounty-scope"
	// SigSOAMailboxOwn is another apex whose SOA names an administrator
	// mailbox at one of the organization's domains; SigSharedSOAMailbox one
	// sharing an outside mailbox with one of its zones.
	SigSOAMailboxOwn    = "soa-mailbox-own-domain"
	SigSharedSOAMailbox = "shared-soa-mailbox"
	// SigPackageOrganization is another apex a package in the organization's
	// verified Maven group names as its publisher's site; SigPackageWebsite
	// one any of the organization's packages names otherwise.
	SigPackageOrganization = "package-publisher-site"
	SigPackageWebsite      = "package-website"
	// SigCodeHostWebsite is another apex a code-host organization tied to
	// one of the organization's domains names as its or a repository's
	// website.
	SigCodeHostWebsite = "code-host-website"
	// SigProfileWebsite is another apex a verified platform profile linked
	// to the organization names among its links.
	SigProfileWebsite = "profile-website"
	// SigHomepageLinkNamed is another apex the homepage of one of the
	// organization's domains links to, crawled or archived, whose label
	// carries that domain's label.
	SigHomepageLinkNamed = "homepage-link-named"
	// SigSiteLinkNamed is another apex at least three of the organization's
	// crawled pages link to, whose label carries the own domain's label.
	SigSiteLinkNamed = "site-link-named"
	// SigLinksToOrganization is a candidate whose own homepage, crawled or
	// archived, links to one of the organization's domains.
	SigLinksToOrganization = "links-to-organization"
	// SigHomepageNamesOrg is a candidate whose own homepage, crawled or
	// archived, names the organization in a copyright notice or schema.org
	// Organization markup.
	SigHomepageNamesOrg = "page-names-organization"
	// SigHomepageLink is another apex the homepage of one of the
	// organization's domains links to that is not named after it; it counts
	// only beside what the other domain's own homepage answers.
	SigHomepageLink = "homepage-link"
	// SigSharedAdsSeller is another apex whose ads.txt lists one of the
	// organization's DIRECT ad seller accounts; SigAdsSellerDomain the domain
	// an ad system's sellers.json gives for such an account.
	SigSharedAdsSeller = "shared-ads-seller"
	SigAdsSellerDomain = "ads-seller-domain"
	// SigAdsOwnerDomain is the owner's business domain the organization's
	// ads.txt names (OWNERDOMAIN).
	SigAdsOwnerDomain = "ads-owner-domain"
	// SigAdsOwnedBy is another apex whose ads.txt names one of the
	// organization's domains as its owner's.
	SigAdsOwnedBy = "ads-owned-by"
	// SigSharedApp is another apex whose app-association files declare one
	// of the apps in the organization's own namespace that its hosts
	// declare; SigSharedVendorApp one declaring another such app, such as a
	// SaaS vendor's; SigSharedAppPublisher one declaring an app from the same
	// developer account (Android signing certificate or Apple team ID).
	SigSharedApp          = "shared-app-association"
	SigSharedVendorApp    = "shared-vendor-app"
	SigSharedAppPublisher = "shared-app-publisher"
	// SigSharedSignIn is another apex the Digital Asset Links file on one of
	// the organization's own hosts lets use the host's saved sign-ins.
	SigSharedSignIn = "shared-sign-in"
	// The strong tiers of the shared-host and SPF signals: a name server or
	// mail exchanger inside the organization's own domains, and a domain
	// that sends all its mail through the organization.
	SigNameServerOwn   = "name-server-own-domain"
	SigMXOwn           = "mx-own-domain"
	SigSPFExclusive    = "spf-authorizes-exclusive"
	SigSharedMX        = "shared-mx"
	SigDMARCReportsTo  = "dmarc-reports-to"
	SigSPFAuthorizes   = "spf-authorizes"
	SigOfficialWebsite = "official-website"
	// SigWebsitePage is a page the organization lists as a website that is
	// not a site's front page; it only corroborates.
	SigWebsitePage = "website-page"
	// Shared service fingerprints: another apex whose service carries the
	// same distinctive fingerprint Identifier as one of the org's services.
	SigSharedAnalyticsID = "shared-analytics-id"
	SigSharedFavicon     = "shared-favicon"
	SigSharedPageContent = "shared-page-content"
	// Identity system: another apex on the same identity tenant (an Entra
	// tenant or Okta organization), and one signing in at a federation
	// server that shares the organization's token-signing certificate.
	SigSharedIdentityTenant = "shared-identity-tenant"
	SigSharedSigningCert    = "shared-signing-certificate"
	// The organization's own address space and zones: a domain the reverse
	// DNS of its registered netblock names, one whose host there has an
	// address record pointing back (both sides agree), and the domain of
	// the primary server its zone's SOA names.
	SigReverseDNSOwnNetwork = "reverse-dns-own-network"
	SigHostInOwnNetwork     = "host-in-own-network"
	SigSOAPrimaryServer     = "soa-primary-server"
	// SigResolvesIntoOwnNetwork is a domain another signal found whose own
	// name, or a host under it, has an address record into a netblock
	// registered to the organization. It corroborates and proposes nothing.
	SigResolvesIntoOwnNetwork = "resolves-into-own-network"
	// What the organization's side answered about a candidate while it was
	// examined, each with the candidate's own record beside it, so both
	// sides say so: a name server of the organization's answers for the
	// candidate's zone with authority, and a domain of the organization's
	// publishes the record that accepts the candidate's DMARC reports.
	SigZoneOnOwnServer = "zone-on-own-name-server"
	SigDMARCAccepted   = "dmarc-reports-accepted"
	// SigLookalikeName counts against a candidate whose name is one typing
	// mistake from one of the organization's domains and that only its own
	// records tie to the organization: a possible impersonation.
	SigLookalikeName = "lookalike-name"
	// SigPartnerRedirect counts against a candidate that only the
	// organization's own site redirecting to it ties to the organization and
	// whose name is not the organization's: more likely a partner's site.
	SigPartnerRedirect = "partner-redirect-name"
	// SigSharedVerificationToken and SigSharedACMEAccount are another
	// domain whose DNS names one of the accounts the organization's own
	// domains name: the same site-verification token, or the same ACME
	// account in its CAA policy.
	SigSharedVerificationToken = "shared-verification-token"
	SigSharedACMEAccount       = "shared-acme-account"
	// SigSharedServiceAccount is another domain whose CNAME, SPF or DMARC
	// records name the same customer account at a mail or DMARC service.
	SigSharedServiceAccount = "shared-service-account"
)

// Horizontal signal matchers: how each signal is found in the graph.
const (
	matchHorRegistrantOrg = "shared_registrant_org"
	matchHorCertOrg       = "certificate_subject_org"
	matchHorNameServer    = "shared_name_server"
	matchHorMX            = "shared_mx"
	matchHorDMARC         = "reports_to"
	matchHorSPF           = "spf_authorizes"
	matchHorWebsite       = "official_website"
	matchHorWebsitePage   = "website_page"
	matchHorFingerprint   = "shared_service_fingerprint"
	matchHorDelegationSet = "provider_delegation_set"
	matchHorAllowedOrigin = "allowed_origin"
	matchHorBountyScope   = "bounty_program_scope"
	matchHorSOAOwn        = "soa_mailbox_own_domain"
	matchHorSOAShared     = "soa_mailbox"
	matchHorNSOwn         = "name_server_own_domain"
	matchHorMXOwn         = "mx_own_domain"
	matchHorSPFExclusive  = "spf_authorizes_exclusive"
	matchHorPackageOrg    = "package_publisher_site"
	matchHorPackageSite   = "package_website"
	matchHorCodeHostSite  = "code_host_website"
	matchHorProfileSite   = "profile_website"
	matchHorHomepageLink  = "homepage_link_named"
	matchHorSiteLink      = "site_link_named"
	matchHorLinksBack     = "links_to_organization"
	matchHorHomepageNames = "homepage_names_organization"
	matchHorHomepageAny   = "homepage_link"
	matchHorAdsSeller     = "shared_ads_seller"
	matchHorAdsSellerDom  = "ads_seller_domain"
	matchHorAdsOwnerDom   = "ads_owner_domain"
	matchHorAdsOwnedBy    = "ads_owned_by"
	matchHorSharedApp     = "shared_app"
	matchHorVendorApp     = "shared_vendor_app"
	matchHorAppPublisher  = "shared_app_publisher"
	matchHorSharedSignIn  = "shared_sign_in"
	matchHorTenant        = "shared_identity_tenant"
	matchHorSigningCert   = "shared_signing_certificate"
	matchHorReverseDNS    = "reverse_dns_own_network"
	matchHorHostInNetwork = "forward_confirmed_reverse_dns"
	matchHorSOAPrimary    = "soa_primary_server"
	matchHorResolvesInto  = "address_into_own_network"
	matchHorLookalike     = "lookalike_name"
	matchHorPartnerName   = "redirect_target_named_otherwise"
	matchHorVerifyToken   = "shared_verification_token"
	matchHorACMEAccount   = "shared_acme_account"
	matchHorServiceAcct   = "shared_service_account"
	matchHorZoneAnswered  = "zone_answered_by_own_server"
	matchHorDMARCAccepted = "dmarc_reports_accepted"
	matchHorRedirectsIn   = "redirects_into_own_site"
	matchHorRedirectsOut  = "own_site_redirects_to"
)

var horizontalMatchers = map[string]bool{matchHorRegistrantOrg: true, matchHorCertOrg: true,
	matchHorNameServer: true, matchHorMX: true, matchHorDMARC: true, matchHorSPF: true, matchHorWebsite: true,
	matchHorWebsitePage: true, matchHorFingerprint: true, matchHorDelegationSet: true, matchHorAllowedOrigin: true,
	matchHorBountyScope: true, matchHorSOAOwn: true, matchHorSOAShared: true,
	matchHorNSOwn: true, matchHorMXOwn: true, matchHorSPFExclusive: true, matchHorPackageOrg: true,
	matchHorPackageSite: true, matchHorAdsSeller: true, matchHorAdsSellerDom: true,
	matchHorAdsOwnerDom: true, matchHorAdsOwnedBy: true, matchHorTenant: true,
	matchHorSigningCert: true, matchHorCodeHostSite: true, matchHorProfileSite: true, matchHorHomepageLink: true, matchHorSiteLink: true, matchHorLinksBack: true, matchHorHomepageNames: true, matchHorHomepageAny: true, matchHorSharedApp: true,
	matchHorAppPublisher: true, matchHorVendorApp: true, matchHorSharedSignIn: true,
	matchHorReverseDNS: true, matchHorHostInNetwork: true, matchHorSOAPrimary: true,
	matchHorResolvesInto: true, matchHorLookalike: true, matchHorZoneAnswered: true, matchHorDMARCAccepted: true,
	matchHorRedirectsIn: true, matchHorRedirectsOut: true, matchHorPartnerName: true, matchHorVerifyToken: true,
	matchHorACMEAccount: true, matchHorServiceAcct: true}

// negativeMatchers are the matchers of the signals that count against a
// candidate.
var negativeMatchers = map[string]bool{matchHorLookalike: true, matchHorPartnerName: true}

var loadHorizontalCatalog = sync.OnceValues(func() (signalCatalog, error) {
	c, err := signalView(UseRelatedDomain)
	if err != nil {
		return c, err
	}

	if err := validateHorizontalSignals(c.Signals); err != nil {
		return c, fmt.Errorf("signals.json %s: %w", UseRelatedDomain, err)
	}
	return c, nil
})

func validateHorizontalSignals(signals []OwnershipSignal) error {
	seen := map[string]bool{}
	for _, s := range signals {
		switch {
		case s.ID == "" || seen[s.ID]:
			return fmt.Errorf("signal %q: missing or repeated id", s.ID)
		case s.Title == "" || s.Kind == "" || s.Finds == "" || s.Rationale == "":
			return fmt.Errorf("signal %s: title, kind, finds and rationale are required", s.ID)
		case s.Strength != StrengthStrong && s.Strength != StrengthSupporting && s.Strength != StrengthNegative:
			return fmt.Errorf("signal %s: strength must be strong, supporting or negative", s.ID)
		case (s.Strength == StrengthNegative) != negativeMatchers[s.Matcher]:
			return fmt.Errorf("signal %s: only the %s and %s matchers are negative", s.ID, matchHorLookalike,
				matchHorPartnerName)
		case s.Weight <= 0 || s.Weight > signalCatalogMaxWeight:
			return fmt.Errorf("signal %s: weight must be in (0, 1]", s.ID)
		case !horizontalMatchers[s.Matcher]:
			return fmt.Errorf("signal %s: unknown matcher %q", s.ID, s.Matcher)
		case len(s.Guards) == 0 || len(s.CounterIndications) == 0:
			return fmt.Errorf("signal %s: guards and counter_indications are required", s.ID)
		}
		if err := validHub(s, horizontalHubMatchers[s.Matcher]); err != nil {
			return err
		}
		if err := validParams(s); err != nil {
			return err
		}
		if err := validAssertedBy(s); err != nil {
			return err
		}
		if err := validStaleAfter(s); err != nil {
			return err
		}

		seen[s.ID] = true
	}

	return validObservations(signals)
}

// HorizontalSignals returns the horizontal domain-correlation signal catalog.
func HorizontalSignals() []OwnershipSignal {
	c, err := loadHorizontalCatalog()
	if err != nil {
		panic(err)
	}

	return c.Signals
}

// horizontalHubMatchers are the related-domain matchers that pivot on a
// shared value, so their signals need a hub limit.
var horizontalHubMatchers = map[string]bool{matchHorCertOrg: true, matchHorNameServer: true, matchHorMX: true,
	matchHorDMARC: true, matchHorSPF: true, matchHorFingerprint: true, matchHorSOAShared: true,
	matchHorAdsSeller: true, matchHorTenant: true, matchHorSigningCert: true, matchHorSharedApp: true,
	matchHorAppPublisher: true, matchHorVendorApp: true, matchHorReverseDNS: true, matchHorHostInNetwork: true,
	matchHorSOAPrimary: true, matchHorResolvesInto: true, matchHorRedirectsIn: true, matchHorRedirectsOut: true,
	matchHorVerifyToken: true, matchHorACMEAccount: true, matchHorServiceAcct: true, matchHorWebsite: true,
	matchHorWebsitePage: true}

// relatedHub is the hub limit of the related-domain signal with id.
func relatedHub(id string) SignalHub {
	if s, ok := LookupHorizontalSignal(id); ok && s.Params.Hub != nil {
		return *s.Params.Hub
	}
	return SignalHub{Limit: GapMaxShared}
}

// LookupHorizontalSignal returns the catalog entry for id.
func LookupHorizontalSignal(id string) (OwnershipSignal, bool) {
	for _, s := range HorizontalSignals() {
		if s.ID == id {
			return s, true
		}
	}

	return OwnershipSignal{}, false
}

// HorizontalConfidence is the 0-100 confidence the related-domains lens records
// for a domain supported by the signal id: the signal's catalog weight times
// 100. An unknown id yields 0, which a lens or scorer test catches.
func HorizontalConfidence(id string) int {
	s, ok := LookupHorizontalSignal(id)
	if !ok {
		return 0
	}

	return int(math.Round(s.Weight * 100))
}

// HorizontalScore combines the catalog weights of the given signal ids into one
// 0-100 confidence with a noisy-OR, so independent signals corroborate — two
// signals score higher than either alone — without ever exceeding 100, and
// reports whether the set includes a strong signal. The caller excludes
// provider- and proxy-owned shared values before scoring. A set with no strong
// signal is corroboration only: the runtime scope-expansion decision treats it
// as needing review rather than an automatic widen, so a lone weak signal (a
// shared name server by itself) never grows scope on its own (principle 8 and
// the horizontal-domain-correlation decided design). A strong signal in
// contributed, which rests on contributions, counts as supporting. A
// negative signal counts against the candidate: each lowers the confidence
// by its weight, and with one the set is never strong, whatever else is in
// it.
func HorizontalScore(ids, contributed []string) (confidence int, strong bool) {
	r := ScoreSignals(UseRelatedDomain, idSignals(ids, contributed), false)
	return r.Confidence, r.Strong
}

// HorizontalSignalsMarkdown renders the horizontal catalog as the user
// documentation in docs/ai/HORIZONTALS.md.
func HorizontalSignalsMarkdown() string {
	c, err := loadHorizontalCatalog()
	if err != nil {
		panic(err)
	}

	var b strings.Builder
	b.WriteString("# Horizontal domain correlation\n\n")
	b.WriteString("<!-- Generated from internal/semantics/signals.json (related-domain uses) by `amass review " +
		"signals domains -format markdown`. Edit that file, not this one. -->\n\n")
	b.WriteString("Horizontal correlation associates more registered (apex) domains with a target organization, so an " +
		"enumeration's scope can be made more complete. Each kind of evidence is a signal, listed here with why it " +
		"counts, what stops it from misfiring, and when it can still mislead. The same text is shown by `amass review " +
		"signals domains`.\n\n")
	b.WriteString("## How signals decide\n\n")
	b.WriteString("- The `related` lens surfaces a candidate apex domain for every signal that supports it, " +
		"recording the strongest signal's confidence (its weight times 100) and the evidence; it never changes scope " +
		"itself.\n")
	b.WriteString("- During enumeration the scope-expansion decision scores a candidate over its signals, with " +
		"provider- and proxy-owned shared values excluded and a name match never sufficient on its own, and is " +
		"reevaluated as new evidence arrives. The classifier reads the same catalog.\n")
	b.WriteString("- A **strong** signal is direct ownership evidence (a shared registrant or certificate-subject " +
		"organization, an official website); a **supporting** signal (a shared name server) corroborates but can be " +
		"shared infrastructure.\n")
	b.WriteString("- A candidate is added without a person only when who is speaking allows it " +
		"([Who asserts the evidence](#who-asserts-the-evidence)). A strong signal asserted by an `authority`, or " +
		"`mutual`, is enough alone. Any other strong signal needs a second party: one more signal, strong or " +
		"supporting, asserted by someone else. A `public` source is no second party to the `candidate`, since " +
		"whoever writes the candidate's records can write to it too. One party's word, however many signals " +
		"carry it, waits for " +
		"review, and a model's opinion of it is kept as advice. A strong signal that rests on what an assistant " +
		"contributed counts as supporting. When a model decides admissions, it is asked about a candidate the " +
		"rule would add, too: its admission adds the candidate, and any other answer leaves it for a person, " +
		"with the answer as advice.\n")
	b.WriteString("- A **negative** signal counts against a candidate: it lowers the confidence by its weight, and a " +
		"candidate that has one is never added by a rule or a model. It waits for a person.\n")
	b.WriteString("- Signals that read the same record share an **observation**, named with each of them below, " +
		"and are one voice in the confidence, at the largest of their weights: a mail exchanger inside the " +
		"organization's domain and a second, shared one are one set of MX records, not two findings.\n")
	b.WriteString("- Evidence **goes stale** when a record it rests on was not seen again although the asset it " +
		"belongs to was, for longer than the signal allows (shown with each signal that ages). A strong signal " +
		"whose evidence is stale counts as supporting, as one that rests on a contribution does: it is still a " +
		"voice, and never the strong one.\n")
	b.WriteString("- A strong signal found only through domains the expansion admitted by itself, by the admission " +
		"rule or a model with no person's approval, counts as supporting too: an admission that went wrong, such " +
		"as a site a vendor hosts and tags with its own analytics containers, does not admit more on its own. " +
		"The same signal through a domain the run started from, or one a person approved, stays strong. A " +
		"candidate found only through such domains waits for a person, whatever a model makes of it, and is left " +
		"out when all that found it is the servers such a domain uses (its name servers, mail exchangers and SOA " +
		"record): those are its hosting company's. A site " +
		"named after the organization is one named after a domain the run started from or a person approved.\n\n")
	b.WriteString("| Signal | Strength | Kind | Weight | Asserted by |\n| --- | --- | --- | --- | --- |\n")
	for _, s := range c.Signals {
		fmt.Fprintf(&b, "| [%s](#%s) | %s | %s | %.2f | %s |\n", s.Title, s.ID, s.Strength, s.Kind, s.Weight,
			s.AssertedBy)
	}
	writeAssertedBySection(&b, "For a related domain it decides whether the evidence is enough to add the "+
		"domain without a person: see [How signals decide](#how-signals-decide).")
	for _, s := range c.Signals {
		fmt.Fprintf(&b, "\n<a id=\"%s\"></a>\n## %s\n\n", s.ID, s.Title)
		fmt.Fprintf(&b, "`%s`: %s %s signal, weight %.2f (confidence %d).\n\n", s.ID, s.Strength, s.Kind, s.Weight,
			HorizontalConfidence(s.ID))
		fmt.Fprintf(&b, "**Finds:** %s\n\n**Why it counts:** %s\n", s.Finds, s.Rationale)
		writeAssertedBy(&b, s)
		writeObservation(&b, s, c.Signals)
		writeStaleAfter(&b, s)
		writeList(&b, "Guards", s.Guards)
		writeList(&b, "Can still mislead when", s.CounterIndications)
		writeHub(&b, s.Params.Hub)
		if signalUses(s.ID)[UseOwnedAsset] {
			fmt.Fprintf(&b, "\nThe same evidence is also ownership evidence: see [%s](SIGNALS.md#%s).\n",
				s.Title, s.ID)
		}
	}

	return b.String()
}

// HorizontalSignalsText renders the horizontal catalog for a terminal.
func HorizontalSignalsText() string {
	var b strings.Builder
	all := HorizontalSignals()
	for i, s := range all {
		if i > 0 {
			b.WriteString("\n")
		}

		fmt.Fprintf(&b, "%s (%s): %s %s signal, weight %.2f (confidence %d)\n", s.Title, s.ID, s.Strength, s.Kind,
			s.Weight, HorizontalConfidence(s.ID))
		fmt.Fprintf(&b, "  Finds: %s\n  Why it counts: %s\n", s.Finds, s.Rationale)
		writeAssertedByText(&b, s)
		writeObservationText(&b, s, all)
		writeStaleAfterText(&b, s)
		for _, g := range s.Guards {
			fmt.Fprintf(&b, "  Guard: %s\n", g)
		}
		for _, c := range s.CounterIndications {
			fmt.Fprintf(&b, "  Can mislead: %s\n", c)
		}
	}

	return b.String()
}
