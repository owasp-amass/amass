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

	"github.com/owasp-amass/amass/v6/internal/graph"
	amassdns "github.com/owasp-amass/amass/v6/internal/net/dns"
	"github.com/owasp-amass/amass/v6/internal/registrant"
	"github.com/owasp-amass/amass/v6/internal/semantics"
	"github.com/owasp-amass/amass/v6/internal/voices"
)

// findRelatedDomains is the search; anchors are the organization's own
// domains when the caller named them, and nil when it did not.
func findRelatedDomains(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, orgID string,
	anchors []string) (RelatedDomainsReport, error) {
	// the pivots go through the same hosts one after another
	g = graph.Cached(g)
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
