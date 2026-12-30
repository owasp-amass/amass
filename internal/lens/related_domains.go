// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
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
