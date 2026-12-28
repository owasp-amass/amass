// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	amassdns "github.com/owasp-amass/amass/v5/internal/net/dns"
	"github.com/owasp-amass/amass/v5/internal/registrant"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	"github.com/owasp-amass/amass/v5/internal/voices"
)

// Horizontal correlation associates more registered (apex) domains with a
// target organization, so an enumeration's scope can be made more complete.
// This read-only lens is the first, safe half: it surfaces the apex domains the
// horizontal signals tie to an organization, each with the evidence and a
// confidence, for a person (or the review-gated scope expansion) to decide on —
// it never grows scope itself (ai-design-principles.md, principles 10 & 13).
//
// The signals, each weak on its own (principle 8) and accumulated per domain:
//   - shared registrant organization: another domain whose WHOIS/RDAP
//     registrant contact names the same organization;
//   - shared certificate subject organization: a TLS certificate whose subject
//     contact names the organization, and the apex domains it covers (its
//     common name and DNS SANs), skipping a shared/CDN certificate;
//   - shared name server: another domain served by the same name server as one
//     of the organization's own domains (from the registration record and from
//     resolved DNS), skipping a shared/provider name server.
//   - shared mail exchanger: another domain whose mail is handled by the same
//     MX host as one of the organization's own domains — the same shape as a
//     name server in OAM — skipping a shared mail provider.
//   - official website: a domain the organization publishes as its own website
//     (e.g. recorded by the Wikidata official-website collector).
//
// A WHOIS privacy proxy or a placeholder organization is shared by many
// unrelated domains, so such a subject is never correlated on. A certificate or
// name server shared by more distinct apexes than the signal's hub limit
// (signals.json) is provider/CDN infrastructure, not shared ownership, and is
// skipped.

// The per-signal confidences come from the horizontal signal catalog
// (internal/semantics/signals.json, related-domain uses), so the lens, the runtime
// scope-expansion decision and the classifier share one source of truth
// (principle 8). Each is the signal's catalog weight times 100.
var (
	relatedCertConfidence    = HorizontalConfidence(SigCertSubjectOrg)
	relatedNSConfidence      = HorizontalConfidence(SigSharedNameServer)
	relatedMXConfidence      = HorizontalConfidence(SigSharedMX)
	relatedDMARCConfidence   = HorizontalConfidence(SigDMARCReportsTo)
	relatedSPFConfidence     = HorizontalConfidence(SigSPFAuthorizes)
	relatedWebsiteConfidence = HorizontalConfidence(SigOfficialWebsite)
)

// websitePageHit is a page an organization lists as a website, on another
// registered domain, which corroborates that domain when another signal
// found it.
type websitePageHit struct {
	apex    string
	page    string
	witness []graph.WitnessEdge
}

// HorizontalDomain is a registered (apex) domain a horizontal signal ties to
// the subject organization, with the evidence and confidence behind it.
// Confidence is the noisy-OR combination of the matched signals' catalog
// weights (HorizontalScore), so a domain found by several signals ranks above
// one found by a single signal. SignalIDs are the catalog ids of those signals,
// for the scorer and the classifier; Signals are the human-readable reasons.
type HorizontalDomain struct {
	Domain     string              `json:"domain"`
	Confidence int                 `json:"confidence"`
	Signals    []string            `json:"signals"`
	SignalIDs  []string            `json:"signal_ids,omitempty"`
	Witness    []graph.WitnessEdge `json:"witness,omitempty"`
	// ContributedSignals are the strong signals among SignalIDs that rest
	// on what assistants contributed; they score as supporting
	// (contributionJudge).
	ContributedSignals []string `json:"contributed_signals,omitempty"`
	// StaleSignals are the strong signals among SignalIDs whose evidence is
	// stale: a record it rests on was not seen again when its asset was.
	// They score as supporting too (stalenessJudge).
	StaleSignals []string `json:"stale_signals,omitempty"`
	// UnvettedSignals are the strong signals among SignalIDs found only
	// through domains the expansion admitted without a person
	// (WithUnvetted). They score as supporting too.
	UnvettedSignals []string `json:"unvetted_signals,omitempty"`
	// UnvettedOnly reports that every signal was found only through domains
	// the expansion admitted by itself: one generation past what a person
	// or the run's own scope vouches for. Such a candidate waits for a
	// person; neither the rule nor a model admits it, so one wrong admission
	// cannot grow the scope on its own.
	UnvettedOnly bool `json:"unvetted_only,omitempty"`
	// Benched says why the domain is benched (BenchedDomain): its stored
	// registration expired or is held, or its page is a parking or for-sale
	// page. A benched domain is not in use as the organization's, so it
	// waits for a person; neither the rule nor a model admits it.
	Benched string `json:"benched,omitempty"`
	// Admission is what the admission rule makes of the signals
	// (HorizontalAdmission): "alone" or "together" when they are enough to
	// add the domain without a person, "review" when they wait for one.
	// AdmissionReason says why.
	Admission       string `json:"admission,omitempty"`
	AdmissionReason string `json:"admission_reason,omitempty"`
}

// RelatedDomainsReport is the result of a horizontal related-domain search for
// one organization.
type RelatedDomainsReport struct {
	OrgID     string             `json:"org_id"`
	Org       string             `json:"org"`
	Domains   []HorizontalDomain `json:"domains"`
	Truncated string             `json:"truncated,omitempty"`
	// HubSkips are the shared values the signals passed over as provider
	// infrastructure, with the limit that stopped each.
	HubSkips []HubSkip `json:"hub_skips,omitempty"`
	// LeftOut are the domains Without took out of Domains.
	LeftOut []string `json:"left_out,omitempty"`
	// OwnDomains are the registered domains the search took as the
	// organization's own, which the signals about its own name servers,
	// mail hosts, mailboxes and pages are measured against: the ones the
	// caller named (FindRelatedDomainsAnchored), or else those whose
	// registration names the organization, or else, when no registration
	// names it (a redacted registrant), its official websites' domains.
	OwnDomains []string `json:"own_domains,omitempty"`
	// OwnFromWebsite reports that OwnDomains are the organization's
	// official websites' domains, no registration naming it.
	OwnFromWebsite bool `json:"own_from_website,omitempty"`
	// OwnTie is what ties OwnDomains to the organization: OwnTieNamed,
	// OwnTieRegistrant or OwnTieWebsite.
	OwnTie string `json:"own_tie,omitempty"`
	// Leads are domains the organization's homepages link to, not named
	// after it, whose own homepages have not been read: neither a candidate
	// nor evidence yet. The caller examines them (reads their registration
	// and their archived homepages), so a later search can weigh whether
	// they answer the link.
	Leads []string `json:"leads,omitempty"`
}

// Without returns the report without the named domains, and without the
// registered domain of a named host, and lists what it took out in LeftOut.
// It is for a reader who names what they have in scope already, so that
// the domains that remain are new to them. The lens cannot tell those
// itself: the database does not record what a run had in scope, and what
// it ties to the organization includes the very domains the signals find.
func (r RelatedDomainsReport) Without(domains ...string) RelatedDomainsReport {
	skip := map[string]bool{}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d == "" {
			continue
		}
		skip[d] = true
		if apex := graph.RegisteredDomain(d); apex != "" {
			skip[apex] = true
		}
	}
	if len(skip) == 0 {
		return r
	}

	kept := make([]HorizontalDomain, 0, len(r.Domains))
	var left []string
	for _, d := range r.Domains {
		if skip[d.Domain] {
			left = append(left, d.Domain)
		} else {
			kept = append(kept, d)
		}
	}
	r.Domains, r.LeftOut = kept, left
	return r
}

// nsSibling is a domain record sharing a name server with the subject's own.
type nsSibling struct {
	apex string
	edge graph.Relation
}

// FindRelatedDomains finds the registered domains the horizontal signals tie to
// an organization, read-only. It returns nothing for a privacy proxy or a
// placeholder organization, which many unrelated domains share (principle 8).
// It takes the domains whose registration names the organization as the
// organization's own, which is the registrant's word alone: a caller that
// knows the organization's domains names them (FindRelatedDomainsAnchored).
func FindRelatedDomains(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, orgID string) (RelatedDomainsReport, error) {
	return findRelatedDomains(ctx, g, schema, orgID, nil)
}

// FindRelatedDomainsAnchored is FindRelatedDomains for a caller that knows
// which registered domains are the organization's own, such as a session
// with its scope: only own are taken as its own, however few, and a domain
// whose registration names the organization is a candidate like any other.
func FindRelatedDomainsAnchored(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, orgID string,
	own []string) (RelatedDomainsReport, error) {
	if own == nil {
		own = []string{}
	}
	return findRelatedDomains(ctx, g, schema, orgID, own)
}

// findRelatedDomains is the search; anchors are the organization's own
// domains when the caller named them, and nil when it did not.
func findRelatedDomains(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, orgID string,
	anchors []string) (RelatedDomainsReport, error) {
	org, err := g.GetAsset(ctx, orgID)
	if err != nil {
		return RelatedDomainsReport{}, err
	}
	if org.Type != "Organization" {
		return RelatedDomainsReport{}, fmt.Errorf("%s is not an Organization", orgID)
	}

	name := graph.ContentString(org, "name")
	report := RelatedDomainsReport{OrgID: orgID, Org: name}
	skips := &hubSkips{}

	// Never correlate on a privacy proxy or a placeholder organization.
	if name == "" || registrant.IsPrivacyProxyName(name) || semantics.IsPlaceholderOrganization(name) {
		return report, nil
	}

	acc := map[string]*HorizontalDomain{}
	witnesses := signalWitnesses{}
	chains := signalChains{}
	add := func(apex, signalID, signal string, witness ...graph.WitnessEdge) {
		apex = strings.ToLower(strings.TrimSpace(apex))
		// a name no registry holds (host.local, a bare internal label, a
		// public suffix itself) is not a registered domain, whatever names it
		if apex == "" || amassdns.RegistrableDomain(apex) == "" {
			return
		}
		d, ok := acc[apex]
		if !ok {
			d = &HorizontalDomain{Domain: apex}
			acc[apex] = d
		}
		if !slices.Contains(d.SignalIDs, signalID) {
			d.SignalIDs = append(d.SignalIDs, signalID)
		}
		if !slices.Contains(d.Signals, signal) {
			d.Signals = append(d.Signals, signal)
		}
		d.Witness = append(d.Witness, witness...)
		witnesses.add(apex, signalID, witness)
		chains.add(apex, signalID, witness)
	}

	// ContactRecord --organization--> Organization: the contacts naming this org.
	contacts, err := g.Edges(ctx, orgID, "in", "organization", time.Time{})
	if err != nil {
		return report, err
	}

	registrantSig := "shared registrant organization: " + name
	certSig := "shared certificate subject organization: " + name
	orgWitness := func(ce graph.Relation) graph.WitnessEdge {
		return graph.WitnessEdge{EdgeID: ce.ID, Label: "organization", RelationType: ce.Type,
			FromID: ce.FromID, FromType: "ContactRecord", ToID: ce.ToID, ToType: "Organization", To: name}
	}

	// ownDRs are the DomainRecords registered to this organization: the
	// anchors of the pivots below unless the caller named the organization's
	// domains.
	var ownDRs []string

	certHub := signalHub(ctx, g, relatedHub(SigCertSubjectOrg), edgeSource("san_dns_name", "out"), "san_dns_name",
		skips)
	nsHub := signalHub(ctx, g, relatedHub(SigSharedNameServer), edgeSource("name_server", "in"), "name_server",
		skips)
	for _, ce := range contacts {
		// DomainRecord --registrant_contact--> ContactRecord.
		drs, err := g.Edges(ctx, ce.FromID, "in", "registrant_contact", time.Time{})
		if err != nil {
			return report, err
		}
		for _, de := range drs {
			dr, err := g.GetAsset(ctx, de.FromID)
			if err != nil {
				continue
			}
			ownDRs = append(ownDRs, de.FromID)
			w := graph.WitnessEdge{EdgeID: de.ID, Label: "registrant_contact", RelationType: de.Type,
				FromID: de.FromID, FromType: "DomainRecord", ToID: de.ToID, ToType: "ContactRecord"}
			add(graph.ContentString(dr, "domain"), SigRegistrantOrg, registrantSig, w, orgWitness(ce))
		}

		// TLSCertificate --subject_contact--> ContactRecord.
		certs, err := g.Edges(ctx, ce.FromID, "in", "subject_contact", time.Time{})
		if err != nil {
			return report, err
		}
		for _, cte := range certs {
			// only a certificate an authority issued carries an
			// authority's word about the organization
			if issuerUnverified(ctx, g, cte.FromID) {
				continue
			}
			apexes := certApexes(ctx, g, cte.FromID)
			if len(apexes) == 0 {
				continue
			}
			if certHub.exceeded(len(apexes), false) {
				// a shared or CDN certificate
				certHub.record(assetName(ctx, g, cte.FromID), len(apexes), false)
				continue
			}
			certW := graph.WitnessEdge{EdgeID: cte.ID, Label: "subject_contact", RelationType: cte.Type,
				FromID: cte.FromID, FromType: "TLSCertificate", ToID: cte.ToID, ToType: "ContactRecord"}
			for _, apex := range sortedRelationKeys(apexes) {
				fq := apexes[apex]
				sanW := graph.WitnessEdge{EdgeID: fq.ID, Label: fq.Label, RelationType: fq.Type,
					FromID: fq.FromID, FromType: "TLSCertificate", ToID: fq.ToID, ToType: "FQDN", To: apex}
				add(apex, SigCertSubjectOrg, certSig, certW, orgWitness(ce), sanW)
			}
		}
	}

	// ownDomains are the organization's registered domains: a name server or
	// mail exchanger inside them is the organization's own, the strong tier
	// of the shared-host signals. ownApexes are their names, and ownDRs
	// from here on their registration records.
	own := registrantAnchors(ctx, g, ownDRs)
	report.OwnTie = OwnTieRegistrant
	if anchors != nil {
		own = namedAnchors(ctx, g, anchors)
		report.OwnTie = OwnTieNamed
	} else if len(own.domains) == 0 {
		// No registration names the organization (a redacted registrant):
		// its official website is its own, as the engine anchors a
		// session's scope expansion on it.
		if sites := websiteDomains(ctx, g, orgID); len(sites) > 0 {
			own = namedAnchors(ctx, g, sites)
			report.OwnFromWebsite = true
			report.OwnTie = OwnTieWebsite
		}
	}
	ownDRs, ownDomains, ownApexes := own.records, own.domains, own.apexes
	report.OwnDomains = ownDomains

	// Shared name server: domains served by the same non-provider name server
	// as one of the organization's own domains.
	seenNS := map[string]bool{}
	for _, drID := range ownDRs {
		nsEdges, err := g.Edges(ctx, drID, "out", "name_server", time.Time{})
		if err != nil {
			continue
		}
		for _, nse := range nsEdges {
			if seenNS[nse.ToID] {
				continue
			}
			seenNS[nse.ToID] = true

			// A name server a known managed-DNS provider operates serves many
			// unrelated customers, so it is never ownership evidence, even when
			// few of its tenants are in the database yet (the same guard as the
			// DNS-record pivot below); a full delegation set is weighed by
			// delegationSetPivot instead.
			host, err := g.GetAsset(ctx, nse.ToID)
			if err == nil && isNameServerProvider(graph.FQDNName(host)) {
				continue
			}
			nsSig, nsLabel := SigSharedNameServer, "shared name server"
			if err == nil && withinAny(graph.FQDNName(host), ownDomains) {
				nsSig, nsLabel = SigNameServerOwn, "name server run by the organization: "+graph.FQDNName(host)
			}

			others, err := g.Edges(ctx, nse.ToID, "in", "name_server", time.Time{})
			if err != nil {
				continue
			}
			apexSet := map[string]bool{}
			var sibs []nsSibling
			for _, oe := range others {
				odr, err := g.GetAsset(ctx, oe.FromID)
				if err != nil {
					continue
				}
				apex := strings.ToLower(strings.TrimSpace(graph.ContentString(odr, "domain")))
				if apex == "" {
					continue
				}
				apexSet[apex] = true
				sibs = append(sibs, nsSibling{apex: apex, edge: oe})
			}
			if nsHub.exceeded(len(apexSet), false) {
				// a shared or provider name server
				nsHub.record(assetName(ctx, g, nse.ToID), len(apexSet), false)
				continue
			}

			nsW := graph.WitnessEdge{EdgeID: nse.ID, Label: "name_server", RelationType: nse.Type,
				FromID: nse.FromID, FromType: "DomainRecord", ToID: nse.ToID, ToType: "FQDN"}
			for _, s := range sibs {
				sibW := graph.WitnessEdge{EdgeID: s.edge.ID, Label: "name_server", RelationType: s.edge.Type,
					FromID: s.edge.FromID, FromType: "DomainRecord", ToID: s.edge.ToID, ToType: "FQDN"}
				add(s.apex, nsSig, nsLabel, nsW, sibW)
			}
		}
	}

	// Same DNS provider delegation set: a domain delegated to exactly the
	// same full set of a unique_set provider's name servers (a Route 53
	// delegation set). Those servers serve thousands of zones each, so the
	// per-server pivot above skips them; only the whole set identifies an
	// account.
	delegationSetPivot(ctx, g, ownDRs, nsHub, add)

	allowedOriginPivot(ctx, g, ownApexes, add)
	redirectPivot(ctx, g, ownApexes, ownDomains,
		signalHub(ctx, g, relatedHub(SigRedirectsIn), graph.HubSource{}, "redirecting host", skips),
		signalHub(ctx, g, relatedHub(SigRedirectsOut), graph.HubSource{}, "redirect target", skips), add)
	bountyScopePivot(ctx, g, name, ownApexes, add)
	packagePivot(ctx, g, ownApexes, ownDomains, add)
	profilePivot(ctx, g, orgID, ownDomains, add)
	// a site named after the organization is named after a domain the run
	// started from or a person approved: one the expansion admitted by
	// itself (an athletics association's, a vendor's) names nobody's sites
	vetted := vettedApexes(ctx, g, ownApexes, unvettedFor(ctx, orgID))
	homepageLinkPivot(ctx, g, vetted, ownDomains, add)
	siteLinkPivot(ctx, g, vetted, ownDomains, add)
	adsSellerPivot(ctx, g, ownApexes, ownDomains, skips, add)
	webFilePivot(ctx, g, ownApexes, ownDomains, skips, add)
	identityPivot(ctx, g, ownApexes, ownDomains, skips, add)
	accountTokenPivot(ctx, g, ownApexes, ownDomains, skips, add)
	soaMailboxPivot(ctx, g, ownApexes, signalHub(ctx, g, relatedHub(SigSharedSOAMailbox), edgeSource("soa_rname",
		"in"), "soa_rname", skips), add)
	soaPrimaryPivot(ctx, g, ownApexes, ownDomains, signalHub(ctx, g, relatedHub(SigSOAPrimaryServer),
		graph.HubSource{}, "SOA primary server", skips), add)
	resolving := reverseDNSPivot(ctx, g, contacts, ownDomains, skips, add)
	// Shared DNS host records resolved via DNS: an apex FQDN's dns_record NS and
	// MX edges, extracted the same way (a name server and a mail exchanger are
	// both an apex pointing to a server FQDN, differing only by RR type). The NS
	// pivot complements the registration name_server pivot above — DNS records
	// exist for any resolved domain, so a sibling whose registration was never
	// fetched is still found — and the MX pivot adds the mail-exchanger signal.
	sharedDNSHostPivot(ctx, g, ownApexes, RRTypeNS, SigSharedNameServer, "shared name server", nsHub,
		isNameServerProvider, ownHostTier{signalID: SigNameServerOwn, label: "name server run by the organization",
			domains: ownDomains}, add)
	sharedDNSHostPivot(ctx, g, ownApexes, rrTypeMX, SigSharedMX, "shared mail exchanger",
		signalHub(ctx, g, relatedHub(SigSharedMX), graph.HubSource{}, "mail exchanger", skips),
		isMailProvider, ownHostTier{signalID: SigMXOwn, label: "mail exchanger run by the organization",
			domains: ownDomains}, add)

	// Mail-policy references: another domain that points its DMARC reporting or
	// SPF sending at one of the organization's own domains.
	dmarcHub := signalHub(ctx, g, relatedHub(SigDMARCReportsTo), graph.HubSource{}, "DMARC reporting domain", skips)
	spfHub := signalHub(ctx, g, relatedHub(SigSPFAuthorizes), graph.HubSource{}, "SPF domain", skips)
	policyReferencePivot(ctx, g, ownApexes, relDMARCReportsTo, SigDMARCReportsTo, "shared DMARC reporting", dmarcHub,
		isPolicyProvider, nil, add)
	policyReferencePivot(ctx, g, ownApexes, relSPFAuthorizes, SigSPFAuthorizes, "SPF authorization", spfHub,
		isPolicyProvider, ownDomains, add)

	// Official website: domains the organization publishes as its own site
	// (Organization --website--> URL --domain--> FQDN). Only a site's front
	// page is its official website; a page it lists (an office's page, a
	// page deep in a site) only corroborates a domain the other signals
	// find (pages, read below), and a host of a service that hosts pages for
	// many organizations never counts.
	var pages []websitePageHit
	if websites, err := g.Edges(ctx, orgID, "out", "website", time.Time{}); err == nil {
		er, _ := g.(graph.EdgeEvidenceReader)
		siteHub := signalHub(ctx, g, relatedHub(SigOfficialWebsite), graph.HubSource{}, "website host", skips)
		for _, we := range websites {
			link, ok := readWebsiteLink(ctx, g, er, we)
			if !ok {
				continue
			}
			doms, err := g.Edges(ctx, we.ToID, "out", "domain", time.Time{})
			if err != nil {
				continue
			}
			for _, de := range doms {
				fq, err := g.GetAsset(ctx, de.ToID)
				if err != nil {
					continue
				}
				host := graph.FQDNName(fq)
				apex := graph.RegisteredDomain(host)
				ownApex := slices.Contains(ownDomains, apex)
				if !ownApex && sharedWebsiteHost(ctx, g, fq.ID, host, ownDomains, siteHub) {
					continue
				}
				webW := graph.WitnessEdge{EdgeID: we.ID, Label: "website", RelationType: we.Type,
					FromID: we.FromID, FromType: "Organization", ToID: we.ToID, ToType: "URL"}
				domW := graph.WitnessEdge{EdgeID: de.ID, Label: "domain", RelationType: de.Type,
					FromID: de.FromID, FromType: "URL", ToID: de.ToID, ToType: "FQDN", To: apex}
				if link.page != "" && !ownApex {
					pages = append(pages, websitePageHit{apex: apex, page: link.page, witness: []graph.WitnessEdge{webW,
						domW}})
					continue
				}
				add(apex, SigOfficialWebsite, "official website", webW, domW)
			}
		}
	}

	// Shared service fingerprints: another apex whose web service carries the
	// same distinctive fingerprint Identifier (analytics id, favicon or page
	// content) as one of the organization's own services. This reaches the
	// service layer, so it needs the relationship schema; without it (a caller
	// that passes none) the rest of the lens still runs.
	if schema != nil {
		if meaning := graph.MeaningsOf(schema); meaning != nil {
			if bounded, ok := g.(graph.BoundedGraph); ok {
				fpReport := &ThirdPartyReport{Root: org, FootprintTypes: map[string]int{}}
				w := newLensWalker(ctx, g, bounded, meaning, schema.Relations(), org, fpReport)
				// the pivot reads the services of the footprint's hosts, never
				// the pages under them, which are nearly all of a large site's
				// footprint (owasp.org: 10626 of 10808 assets, most of the
				// lens's time in the walk)
				w.skipHostedURLs = true
				sharedFingerprintPivot(ctx, g, w, org, skips, add)
			}
		}
	}

	// what the organization's side confirmed of the candidates found above
	below := confirmations(ctx, g, acc, ownDomains, ownApexes, add)
	// and their mail-policy references to a name below one of the
	// organization's domains (include:_spf.example.com), which the pivots
	// above, starting from its apex names, do not see. They add to the
	// candidates found and propose none.
	found := func(apex, signalID, signal string, witness ...graph.WitnessEdge) {
		if _, ok := acc[apex]; ok {
			add(apex, signalID, signal, witness...)
		}
	}
	policyReferencePivot(ctx, g, below[relDMARCReportsTo], relDMARCReportsTo, SigDMARCReportsTo,
		"shared DMARC reporting", dmarcHub, isPolicyProvider, nil, found)
	policyReferencePivot(ctx, g, below[relSPFAuthorizes], relSPFAuthorizes, SigSPFAuthorizes, "SPF authorization",
		spfHub, isPolicyProvider, ownDomains, found)
	// the pages the organization lists, on the domains found
	for _, p := range pages {
		found(p.apex, SigWebsitePage, "a page the organization lists ("+p.page+")", p.witness...)
	}
	// the candidates' own homepages linking back to the organization's site
	candidates := make([]string, 0, len(acc))
	for apex := range acc {
		candidates = append(candidates, apex)
	}
	sort.Strings(candidates)
	names := orgKnownNames(ctx, g, org)
	linksBack(ctx, g, candidates, ownDomains, found)
	homepageNotices(ctx, g, candidates, names, ownDomains, found)
	// the domains its homepages link to that are not named after it: a
	// candidate when its own homepage answers, else a lead to examine
	isFound := make(map[string]bool, len(acc))
	for apex := range acc {
		isFound[apex] = true
	}
	report.Leads = homepageLeads(ctx, g, isFound, vetted, ownDomains, names, add)
	// last: it corroborates the candidates the signals above found
	corroborateResolving(resolving, acc, add)
	// and what counts against one, once all that speaks for it is known
	impersonationGuard(acc, ownDomains, add)
	partnerRedirectGuard(acc, names, ownDomains, add)

	report.Domains = make([]HorizontalDomain, 0, len(acc))
	judge := newContributionJudge(ctx, g)
	ages := newStalenessJudge(ctx, g)
	vetting := newUnvettedJudge(ctx, g, unvettedFor(ctx, orgID), ownDomains)
	for _, d := range acc {
		d.ContributedSignals = witnesses.contributed(judge, d.Domain, d.SignalIDs, LookupHorizontalSignal)
		d.StaleSignals = chains.stale(ages, d.Domain, d.SignalIDs, LookupHorizontalSignal)
		d.UnvettedSignals = chains.unvetted(vetting, d.Domain, d.SignalIDs, LookupHorizontalSignal)
		d.UnvettedOnly = chains.onlyUnvetted(vetting, d.Domain, d.SignalIDs)
		if d.UnvettedOnly && servedOnly(d.SignalIDs) {
			continue
		}
		// One confidence definition: the noisy-OR of the matched signals'
		// catalog weights, so corroborating signals rank a domain higher.
		d.Confidence, _ = HorizontalScore(d.SignalIDs, d.Lowered())
		v := HorizontalAdmission(d.SignalIDs, d.Lowered())
		d.Admission, d.AdmissionReason = v.How, v.Reason
		if why, err := BenchedDomain(ctx, g, d.Domain, time.Time{}); err == nil && why != "" {
			d.Benched = why
			d.Signals = append(d.Signals, BenchedSignalPrefix+why)
			d.Admission, d.AdmissionReason = voices.Review, "the domain is benched: "+why
		}
		report.Domains = append(report.Domains, *d)
	}
	sort.Slice(report.Domains, func(i, j int) bool { return report.Domains[i].Domain < report.Domains[j].Domain })
	report.HubSkips = skips.sorted()
	return report, nil
}

// servedOnly reports whether a candidate was found by nothing but the
// servers that a domain of the organization's side uses: its name servers,
// its mail exchangers, and what its SOA record names. For a domain the
// expansion admitted by itself, such as a chapter's or a project's site,
// those are its hosting company's, and lead to the company and its other
// customers. On a domain the run started from or a person approved they
// still count, since an organization that runs its own servers is found by
// them.
func servedOnly(signals []string) bool {
	return !slices.ContainsFunc(signals, func(id string) bool {
		switch id {
		case SigSharedNameServer, SigSharedMX, SigSOAPrimaryServer, SigSharedSOAMailbox:
			return false
		}
		return true
	})
}

// Lowered are the domain's strong signals that count as supporting: those
// that rest on contributions, those whose evidence is stale, and those found
// only through domains admitted without a person.
func (d HorizontalDomain) Lowered() []string {
	if len(d.StaleSignals) == 0 && len(d.UnvettedSignals) == 0 {
		return d.ContributedSignals
	}

	out := slices.Clone(d.ContributedSignals)
	for _, id := range slices.Concat(d.StaleSignals, d.UnvettedSignals) {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// HorizontalExpansion partitions a related-domains report into the candidates
// whose evidence justifies adding them to scope during enumeration (expand)
// and those that need review (needsReview). It is the decision the runtime
// scope-expansion pass consumes: a candidate expands only when the admission
// rule says its signals are enough without a person (HorizontalAdmission): a
// strong signal an authority or both sides assert, or a strong signal with a
// second party's. One party's word waits, however strong, and so does a lone
// weak signal such as a shared name server, and so does a candidate found
// only through domains the expansion admitted by itself (UnvettedOnly), and
// so does a benched one (Benched). A trained model and the main model
// adjudicate the needs-review set, except those UnvettedOnly and Benched
// ones, which a person decides.
func HorizontalExpansion(r RelatedDomainsReport) (expand, needsReview []HorizontalDomain) {
	for _, d := range r.Domains {
		if !d.UnvettedOnly && d.Benched == "" && HorizontalAdmission(d.SignalIDs, d.Lowered()).Admits {
			expand = append(expand, d)
		} else {
			needsReview = append(needsReview, d)
		}
	}

	return expand, needsReview
}

// certApexes returns the apex (registered) domains a certificate covers — the
// registered domains of its common name and DNS SAN FQDNs — each mapped to one
// representative edge for the witness.
func certApexes(ctx context.Context, g graph.Graph, certID string) map[string]graph.Relation {
	out := map[string]graph.Relation{}
	for _, label := range []string{"common_name", "san_dns_name"} {
		edges, err := g.Edges(ctx, certID, "out", label, time.Time{})
		if err != nil {
			continue
		}
		for _, e := range edges {
			fq, err := g.GetAsset(ctx, e.ToID)
			if err != nil {
				continue
			}
			apex := graph.RegisteredDomain(graph.FQDNName(fq))
			if apex == "" {
				continue
			}
			if _, ok := out[apex]; !ok {
				out[apex] = e
			}
		}
	}

	return out
}

// issuerUnverified reports whether the certificate is one Amass has only
// on a server's own word and whose chain was not verified against the
// public certificate authorities (graph.IssuerCheckProp), by the newest
// check of it. Such a certificate says what its maker chose.
func issuerUnverified(ctx context.Context, g graph.Graph, certID string) bool {
	evidence, err := g.Evidence(ctx, certID, 100)
	return err == nil && latestPropertyValue(evidence, graph.IssuerCheckProp) == graph.IssuerUnverified
}

// FormatRelatedDomainsReport renders a related-domain search for a terminal.
func FormatRelatedDomainsReport(r RelatedDomainsReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Related domains for %s [%s]", r.Org, r.OrgID)
	if r.Truncated != "" {
		fmt.Fprintf(&b, " (truncated: %s)", r.Truncated)
	}
	b.WriteString("\n")
	if len(r.OwnDomains) > 0 {
		from := ""
		if r.OwnFromWebsite {
			from = " (its official website; no registration names it)"
		}
		fmt.Fprintf(&b, "Taken as the organization's own%s: %s\n", from, strings.Join(r.OwnDomains, ", "))
	}
	switch {
	case len(r.Domains) == 0 && len(r.LeftOut) > 0:
		b.WriteString("No other related domains found.\n")
	case len(r.Domains) == 0:
		b.WriteString("No related domains found.\n")
	}
	for _, d := range r.Domains {
		fmt.Fprintf(&b, "  %s (confidence %d): %s\n", d.Domain, d.Confidence, strings.Join(d.Signals, ", "))
		if text := admissionText(d); text != "" {
			fmt.Fprintf(&b, "    %s\n", text)
		}
		if len(d.StaleSignals) > 0 {
			fmt.Fprintf(&b, "    stale evidence, counted as supporting: %s\n", strings.Join(d.StaleSignals, ", "))
		}
	}
	if len(r.LeftOut) > 0 {
		fmt.Fprintf(&b, "Left out, named as in scope: %s\n", strings.Join(r.LeftOut, ", "))
	}
	if text := hubSkipText(r.HubSkips); text != "" {
		b.WriteString(strings.TrimSpace(text) + "\n")
	}

	return b.String()
}
