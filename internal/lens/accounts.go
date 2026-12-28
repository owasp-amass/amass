// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// LensAccounts asks which platform accounts a domain or organization has —
// code hosts, social media and the like — computed from the profile URLs
// stored for it. The accounts are derived when asked, not written: the URL is
// the evidence (ai-design-principles.md, principle 10). Nothing is written and
// no page is fetched.
const LensAccounts = "accounts"

var accountsLens = SubjectLens{
	Name:        LensAccounts,
	Command:     "accounts",
	Description: "Platform accounts (code hosts, social media) from its stored profile URLs and the profiles collectors found",
	Examples: []string{"What accounts does <organization> have?",
		"Is <organization> on GitHub, and under what handle?",
		"Which social-media accounts are tied to <domain>?"},
	Find: func(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
		opts Options) (Report, error) {
		return FindAccounts(ctx, g, schema, root, opts.Limits)
	},
}

// AccountEntry is one platform account derived from a stored URL.
type AccountEntry struct {
	Platform string `json:"platform"`
	Type     string `json:"type"`
	Handle   string `json:"handle"`
	URL      string `json:"url"`
	// URLID is the stored URL asset the account was derived from — the
	// evidence a review proposal cites.
	URLID string `json:"url_id,omitempty"`
	// AccountID is the stored Account, when a collector stored the account
	// (then URL is its profile page). Status is AccountVerified or
	// AccountLead, VerifiedBy who vouches for a verified one (the platform,
	// a page in scope, a person), TiedBy what a lead says of itself that
	// names the footprint (its own word, so it verifies nothing), and Seed
	// whether its handle was the organization's or a person's.
	AccountID  string `json:"account_id,omitempty"`
	Status     string `json:"status,omitempty"`
	VerifiedBy string `json:"verified_by,omitempty"`
	TiedBy     string `json:"tied_by,omitempty"`
	Seed       string `json:"seed,omitempty"`
	// Relevance is what the main model judged of a lead (relevant,
	// unrelated or unclear), with its confidence and reason, when it was
	// asked and left it a lead. RelevanceAnswer, RelevanceBy and
	// RelevanceConfidence are its parts, and RelevanceFeatures what the lead
	// was judged on (ai.AccountRelevanceFeatures), which a review proposal
	// keeps for the account-relevance classifier.
	Relevance           string             `json:"relevance,omitempty"`
	RelevanceAnswer     string             `json:"relevance_answer,omitempty"`
	RelevanceBy         string             `json:"relevance_by,omitempty"`
	RelevanceConfidence int                `json:"relevance_confidence,omitempty"`
	RelevanceFeatures   map[string]float64 `json:"relevance_features,omitempty"`
}

// AccountsReport is the result of the accounts lens.
type AccountsReport struct {
	lensBase
	Accounts []AccountEntry `json:"accounts"`
	// ByPlatform counts the accounts on each platform, most first.
	ByPlatform []ChangeGroup `json:"by_platform,omitempty"`
	// Owner and OwnerID name the organization the accounts are proposed to
	// belong to (the subject's owning organization, or the subject itself).
	Owner   string `json:"owner,omitempty"`
	OwnerID string `json:"owner_id,omitempty"`
}

// FindAccounts lists the platform accounts a domain or organization has,
// computed from the profile URLs stored for it. It reads only.
func FindAccounts(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (AccountsReport, error) {
	g = graph.Cached(g)
	var out AccountsReport
	s, err := newScope(ctx, g, schema, root, limits, LensAccounts)
	if err != nil {
		return out, err
	}

	urls, err := s.ownedURLs()
	if err != nil {
		return out, err
	}

	out.Owner, out.OwnerID = graph.AssetLabel(s.root), s.root.ID
	if len(s.owners) > 0 {
		out.Owner, out.OwnerID = graph.AssetLabel(s.owners[0]), s.owners[0].ID
	}

	byPlatform := map[string]*ChangeGroup{}
	var order []string
	seen := map[string]bool{}
	add := func(entry AccountEntry) {
		key := entry.Platform + "\x00" + strings.ToLower(entry.Handle)
		if seen[key] {
			return
		}
		seen[key] = true
		out.Accounts = append(out.Accounts, entry)
		if entry.Status == AccountLead {
			return
		}

		g, ok := byPlatform[entry.Platform]
		if !ok {
			g = &ChangeGroup{Key: entry.Platform}
			byPlatform[entry.Platform] = g
			order = append(order, entry.Platform)
		}
		g.Count++
		if len(g.Examples) < subdomainsExamples {
			graph.AddUnique(&g.Examples, entry.Handle)
		}
	}

	// Stored accounts first, so a profile URL naming the same account adds
	// nothing.
	for _, entry := range s.storedAccounts() {
		add(entry)
	}
	for _, u := range urls {
		if _, entry, ok := matchAccount(urlRaw(u)); ok {
			entry.URLID = u.ID
			add(entry)
		}
	}

	sort.Slice(out.Accounts, func(i, j int) bool {
		if out.Accounts[i].Platform != out.Accounts[j].Platform {
			return out.Accounts[i].Platform < out.Accounts[j].Platform
		}
		return out.Accounts[i].Handle < out.Accounts[j].Handle
	})
	out.ByPlatform = make([]ChangeGroup, 0, len(order))
	for _, k := range order {
		out.ByPlatform = append(out.ByPlatform, *byPlatform[k])
	}
	sort.SliceStable(out.ByPlatform, func(i, j int) bool {
		if out.ByPlatform[i].Count != out.ByPlatform[j].Count {
			return out.ByPlatform[i].Count > out.ByPlatform[j].Count
		}
		return out.ByPlatform[i].Key < out.ByPlatform[j].Key
	})
	out.lensBase = s.base()
	return out, nil
}

// matchAccount recognizes a platform account in a URL
// (semantics.AccountHandle).
func matchAccount(raw string) (string, AccountEntry, bool) {
	p, handle, ok := semantics.AccountHandle(raw)
	if !ok {
		return "", AccountEntry{}, false
	}
	return p.Platform, AccountEntry{Platform: p.Platform, Type: p.AccountType, Handle: handle, URL: raw}, true
}

// Text implements Report.
func (r AccountsReport) Text() string {
	var b strings.Builder
	subject := graph.AssetLabel(r.Root)
	if len(r.Owners) > 0 {
		subject += " and " + strings.Join(r.Owners, ", ")
	}

	var held, leads []AccountEntry
	for _, a := range r.Accounts {
		if a.Status == AccountLead {
			leads = append(leads, a)
		} else {
			held = append(held, a)
		}
	}
	fmt.Fprintf(&b, "Platform accounts of %s: %d account(s) on %d platform(s), %d lead(s) (%d reads).\n",
		subject, len(held), len(r.ByPlatform), len(leads), r.Reads)

	if len(r.Accounts) == 0 {
		b.WriteString("\nNo platform account is recognizable from the stored URLs or stored profiles.\n")
		return b.String()
	}

	if len(held) > 0 {
		b.WriteString("\n")
	}
	for _, a := range held {
		fmt.Fprintf(&b, "  %s: %s (%s)%s\n", a.Platform, a.Handle, a.URL, accountNote(a))
	}
	if len(leads) > 0 {
		b.WriteString("\nLeads: a profile under a handle taken from the footprint that names nothing in it. " +
			"Two people can hold one handle, so these are not attributed:\n")
		for _, a := range leads {
			fmt.Fprintf(&b, "  %s: %s (%s)%s\n", a.Platform, a.Handle, a.URL, accountNote(a))
		}
	}

	b.WriteString("\nThese come from stored profile URLs and the profiles the collectors stored, not a live lookup." +
		r.partialNote() + "\n")
	return b.String()
}

// Facts implements Report.
func (r AccountsReport) Facts() []string {
	out := make([]string, 0, len(r.Accounts))
	for _, a := range r.Accounts {
		switch {
		case a.Status == AccountLead:
			out = append(out, "unverified "+a.Platform+" profile "+a.Handle+" (shares a handle from the footprint)")
		case a.Seed == semantics.SeedPerson:
			out = append(out, a.Platform+" account "+a.Handle+" of a person in the footprint")
		default:
			out = append(out, a.Platform+" account "+a.Handle)
		}
	}
	return out
}

// accountNote says what tied a stored account, and whether it is a
// person's.
func accountNote(a AccountEntry) string {
	var parts []string
	if a.Seed == semantics.SeedPerson {
		parts = append(parts, "a person's")
	}
	if a.VerifiedBy != "" {
		parts = append(parts, "verified by "+a.VerifiedBy)
	}
	if a.TiedBy != "" {
		parts = append(parts, "names "+a.TiedBy+" in its own profile")
	}
	if a.Relevance != "" {
		parts = append(parts, "judged "+a.Relevance)
	}
	if len(parts) == 0 {
		return ""
	}
	return " - " + strings.Join(parts, "; ")
}
