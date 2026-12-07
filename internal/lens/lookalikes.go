// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lookalike"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// AccountJudgedUnrelated is the judgment stored on a lead that is someone
// else's (the account-relevance answer et.AccountUnrelated), whether the
// rules left it a lead or the judge answered.
const AccountJudgedUnrelated = "unrelated"

// LensLookalikes asks for registered domains that look like a domain's or
// organization's.
const LensLookalikes = "lookalike_domains"

var lookalikesLens = SubjectLens{
	Name:    LensLookalikes,
	Command: "lookalikes",
	Description: "List stored domains one typo from a domain's or organization's, or under another suffix, " +
		"whether each looks like its own or another party's, and profiles under its handles that others hold. " +
		"Read-only",
	Examples: []string{"Are there lookalike domains of <domain>?",
		"Is anyone holding <organization>'s handle on social platforms?",
		"Has anyone registered typosquatting domains of <organization>?",
		"Which domains imitating <domain> can receive mail?"},
	Find: func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		opts Options) (Report, error) {
		return FindLookalikes(ctx, g, schema, root, opts.Limits)
	},
}

// Who a lookalike seems to belong to.
const (
	// LookalikeOwn: it is in the subject's controlled footprint.
	LookalikeOwn = "own"
	// LookalikeOwnDNS: its name servers are on the subject's domains, as a
	// defensive registration's often are.
	LookalikeOwnDNS = "own_name_servers"
	// LookalikeOwnMail: a domain of the subject's sends its DMARC reports to
	// it, which only its own domains, or a provider it hires, receive.
	LookalikeOwnMail = "own_mail_reports"
	// LookalikeOther: nothing stored ties it to the subject.
	LookalikeOther = "other"
)

// Lookalike is one stored registered domain that looks like a subject's.
type Lookalike struct {
	Domain   string   `json:"domain"`
	Imitates string   `json:"imitates"`
	Owner    string   `json:"owner"`
	Mail     bool     `json:"mail"`
	Hosts    []string `json:"name_server_hosts,omitempty"`
	// Registrant is the party its registration names, when one is stored.
	Registrant string `json:"registrant,omitempty"`
	// Copies is what its homepage, live or archived, shares with a page in
	// the subject's footprint (lookalike_pages.go), and LikelyClone reports
	// whether that is more than a title.
	Copies      []string `json:"copies,omitempty"`
	LikelyClone bool     `json:"likely_clone,omitempty"`
	// ReportsFrom is the subject's domain whose DMARC record sends its
	// reports to the lookalike, when one does.
	ReportsFrom string `json:"dmarc_reports_from,omitempty"`
}

// LookalikeReport is the result of the lookalike domains lens.
type LookalikeReport struct {
	lensBase
	Domains    []string    `json:"domains"`
	Checked    int         `json:"checked"`
	Lookalikes []Lookalike `json:"lookalikes"`
	Sources    []string    `json:"sources"`
	// Handles are the platform profiles under the subject's own handles
	// that are someone else's (the accounts lens's leads judged unrelated):
	// the same imitation on platforms that domains are on the web.
	Handles []AccountEntry `json:"handles,omitempty"`
}

// FindLookalikes computes the lookalikes of root's registered domains, as
// the lookalike collection does, and reports those stored. It reads only.
func FindLookalikes(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (LookalikeReport, error) {
	var out LookalikeReport
	rules, err := lookalike.LoadRules()
	if err != nil {
		return out, err
	}

	out.Sources = []string{rules.TypoSource, rules.TLDSource}

	s, err := newScope(ctx, g, schema, root, limits, "lookalikes")
	if err != nil {
		return out, err
	}

	for d := range s.ownDomains {
		if _, _, ok := lookalike.Split(d); ok && !reservedName(d) {
			out.Domains = append(out.Domains, d)
		}
	}

	sort.Strings(out.Domains)

	// the candidates stop with a share of the time left, so a large
	// footprint gives a partial answer rather than none
	stop := softStop(ctx)
	// the subject's own domains are not lookalikes of each other
	seen := map[string]bool{}
	for _, d := range out.Domains {
		seen[d] = true
	}
	for _, d := range out.Domains {
		for _, c := range rules.Candidates(d) {
			if seen[c] {
				continue
			}

			seen[c] = true
			if s.spent() {
				break
			}
			if !stop.IsZero() && time.Now().After(stop) {
				s.w.truncate("time limit")
				break
			}

			s.report.Reads++
			out.Checked++
			a, ok := s.lookupName(c)
			if !ok {
				continue
			}

			l, err := s.lookalike(a, c, d)
			if err != nil {
				return out, err
			}

			out.Lookalikes = append(out.Lookalikes, l)
		}
	}

	// The handles are the profiles the collectors stored under the
	// organization's handles, seeded by its own domains: read from this
	// footprint, not from a second walk of the accounts lens's larger one
	for _, a := range s.storedAccounts() {
		if a.Status == AccountLead && a.RelevanceAnswer == AccountJudgedUnrelated &&
			(a.Seed == "" || a.Seed == semantics.SeedOrganization) {
			out.Handles = append(out.Handles, a)
		}
	}

	rank := map[string]int{LookalikeOther: 0, LookalikeOwnDNS: 1, LookalikeOwnMail: 1, LookalikeOwn: 2}
	sort.SliceStable(out.Lookalikes, func(i, j int) bool {
		a, b := out.Lookalikes[i], out.Lookalikes[j]
		if rank[a.Owner] != rank[b.Owner] {
			return rank[a.Owner] < rank[b.Owner]
		}
		if a.LikelyClone != b.LikelyClone {
			return a.LikelyClone
		}
		if a.Mail != b.Mail {
			return a.Mail
		}

		return a.Domain < b.Domain
	})
	out.lensBase = s.base()
	return out, nil
}

// lookalike reads what is stored about a lookalike: its name servers, mail
// servers and registrant, and whom it seems to belong to.
func (s *scope) lookalike(a graph.Asset, domain, imitates string) (Lookalike, error) {
	l := Lookalike{Domain: domain, Imitates: imitates, Owner: LookalikeOther}
	if _, own := s.owned[a.ID]; own {
		l.Owner = LookalikeOwn
	}

	steps, err := s.w.steps(a)
	if err != nil {
		return l, err
	}

	ownDNS := false
	rules := loadDomainRules()
	for _, st := range steps {
		if !st.forward && st.edge.Label == "domain" && st.other.Type == "URL" {
			if err := s.pageCopies(&l, st.other); err != nil {
				return l, err
			}
		}
		// a domain of the subject's sends its DMARC reports here
		if !st.forward && st.edge.Label == "dmarc_reports_to" && l.ReportsFrom == "" &&
			s.ownDomains[graph.RegisteredDomain(graph.FQDNName(st.other))] {
			l.ReportsFrom = graph.FQDNName(st.other)
		}
		if !st.forward {
			continue
		}
		switch {
		case mailRR(st.edge):
			l.Mail = true
		case delegationRR(st.edge):
			host := graph.FQDNName(st.other)
			graph.AddUnique(&l.Hosts, host)
			if s.ownDomains[graph.RegisteredDomain(host)] {
				ownDNS = true
			}
		case st.purpose == rules.RegistrationPurpose && l.Registrant == "":
			if name, own, err := s.registrantOf(st.other); err != nil {
				return l, err
			} else if name != "" {
				l.Registrant = name
				if own && l.Owner == LookalikeOther {
					l.Owner = LookalikeOwnDNS
				}
			}
		}
	}
	if ownDNS && l.Owner == LookalikeOther {
		l.Owner = LookalikeOwnDNS
	}
	if l.ReportsFrom != "" && l.Owner == LookalikeOther {
		l.Owner = LookalikeOwnMail
	}

	sort.Strings(l.Hosts)
	sort.Strings(l.Copies)
	return l, nil
}

// registrantOf names the party a registration record's registrant is, and
// whether it is the subject.
func (s *scope) registrantOf(rec graph.Asset) (string, bool, error) {
	steps, err := s.w.steps(rec)
	if err != nil {
		return "", false, err
	}
	for _, st := range steps {
		if st.forward && st.edge.Label == "registrant" {
			name, _, own, err := s.party(st.other)
			return name, own, err
		}
	}

	return "", false, nil
}

// Text implements Report.
func (r LookalikeReport) Text() string {
	var b strings.Builder
	others := 0
	for _, l := range r.Lookalikes {
		if l.Owner == LookalikeOther {
			others++
		}
	}

	fmt.Fprintf(&b, "Lookalike domains of %s: %d stored of %d checked for %d domain(s); %d not tied to it.\n",
		lookalikeSubject(r.Root, r.Owners), len(r.Lookalikes), r.Checked, len(r.Domains), others)
	if len(r.Lookalikes) == 0 {
		b.WriteString("\nNone stored. Lookalikes are collected during enumeration of the domain.\n")
	}

	titles := map[string]string{LookalikeOther: "Not tied to it", LookalikeOwnDNS: "On its own name servers or registrant",
		LookalikeOwnMail: "Receiving its DMARC reports (likely its own)", LookalikeOwn: "In its own footprint"}
	for _, owner := range []string{LookalikeOther, LookalikeOwnDNS, LookalikeOwnMail, LookalikeOwn} {
		var lines []string
		for _, l := range r.Lookalikes {
			if l.Owner != owner {
				continue
			}

			line := fmt.Sprintf("  %s (like %s)", l.Domain, l.Imitates)
			var notes []string
			if l.Mail {
				notes = append(notes, "receives mail")
			}
			if l.Registrant != "" {
				notes = append(notes, "registrant "+l.Registrant)
			}
			if len(l.Hosts) > 0 {
				notes = append(notes, "name servers "+strings.Join(l.Hosts, ", "))
			}
			if l.ReportsFrom != "" {
				notes = append(notes, "receives the DMARC reports of "+l.ReportsFrom)
			}
			// a lookalike something ties to the subject that shares its
			// pages is its own copy, not an impersonation
			if l.LikelyClone && l.Owner == LookalikeOther {
				notes = append(notes, "LIKELY CLONE, its homepage shares "+strings.Join(l.Copies, ", "))
			} else if len(l.Copies) > 0 {
				notes = append(notes, "its homepage shares "+strings.Join(l.Copies, ", "))
			}
			if len(notes) > 0 {
				line += ": " + strings.Join(notes, "; ")
			}

			lines = append(lines, line)
		}
		if len(lines) > 0 {
			fmt.Fprintf(&b, "\n%s (%d):\n%s\n", titles[owner], len(lines), strings.Join(lines, "\n"))
		}
	}

	if len(r.Handles) > 0 {
		fmt.Fprintf(&b, "\nProfiles under its handles held by others (%d):\n", len(r.Handles))
		for _, h := range r.Handles {
			fmt.Fprintf(&b, "  %s %q (%s): %s\n", h.Platform, h.Handle, h.URL, h.Relevance)
		}
		b.WriteString("Someone else holds these handles: squatting or impersonation, or another holder of " +
			"the same name.\n")
	}

	b.WriteString("\nOne insertion, deletion, adjacent-key substitution or transposition away, or another suffix " +
		"(Moore and Edelman's typo models). A lookalike is not necessarily hostile: many are defensive " +
		"registrations or unrelated names." + r.partialNote() + "\n")
	return b.String()
}

func lookalikeSubject(root graph.Asset, owners []string) string {
	label := graph.AssetLabel(root)
	if len(owners) > 0 {
		label += " and " + strings.Join(owners, ", ")
	}

	return label
}

// Facts implements Report: whom each lookalike seems to belong to, whether
// it receives mail, and its name.
func (r LookalikeReport) Facts() []string {
	out := make([]string, 0, len(r.Lookalikes))
	for _, l := range r.Lookalikes {
		kind := "lookalike_" + l.Owner
		switch {
		case l.Owner == LookalikeOther && l.LikelyClone:
			kind = "lookalike_clone"
		case l.Owner == LookalikeOther && l.Mail:
			kind = "lookalike_mail"
		}

		out = append(out, kind+" "+l.Domain)
	}
	for _, h := range r.Handles {
		out = append(out, "handle_held_by_other "+h.Platform+":"+h.Handle)
	}

	return out
}

// softStop is when a lens's own reads stop, leaving a share of the time
// left before ctx's deadline to write the answer (zero without a deadline).
func softStop(ctx context.Context) time.Time {
	deadline, ok := ctx.Deadline()
	if !ok {
		return time.Time{}
	}
	return deadline.Add(-time.Until(deadline) / footprintReserve)
}
