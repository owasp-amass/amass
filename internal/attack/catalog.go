// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package attack chains the lenses' findings into attack paths: what an
// attacker could do with them, step by step, from a way in to an outcome
// (docs/ai/ATTACK_PATHS_DESIGN.md). It only describes: nothing here tests,
// probes or contacts anything, and every step rests on a finding of an
// existing lens. The rules are data, in internal/semantics/attack_rules.json.
package attack

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/owasp-amass/amass/v5/internal/lens"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// The likelihoods of a step, from least to most.
const (
	Low    = "low"
	Medium = "medium"
	High   = "high"
)

// likelihoodRank orders the likelihoods.
var likelihoodRank = map[string]int{Low: 1, Medium: 2, High: 3}

// The groups of rules.
const (
	GroupWayIn    = "way_in"
	GroupMovingOn = "moving_on"
	GroupOutcome  = "outcome"
)

// Technique is a MITRE ATT&CK technique (or tactic, TA....).
type Technique struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Read is the lens finding kinds a rule reads, and how likely they make its
// step.
type Read struct {
	Lens       string   `json:"lens"`
	Kinds      []string `json:"kinds"`
	Likelihood string   `json:"likelihood"`
}

// Rule turns lens findings into a step of an attack path: what the
// attacker must already hold (NeedsAll, every state; NeedsAny, at least
// one), what it reads, and what it leads to (a state or an outcome).
type Rule struct {
	ID         string      `json:"id"`
	Number     int         `json:"number"`
	Title      string      `json:"title"`
	Group      string      `json:"group"`
	Tactic     string      `json:"tactic"`
	Techniques []Technique `json:"techniques"`
	Reads      []Read      `json:"reads,omitempty"`
	NeedsAll   []string    `json:"needs_all,omitempty"`
	NeedsAny   []string    `json:"needs_any,omitempty"`
	LeadsTo    string      `json:"leads_to"`
	Plain      string      `json:"plain"`
	Fix        string      `json:"fix"`
	Misleads   []string    `json:"misleads"`
}

// Outcome is where a path ends, and how much it matters.
type Outcome struct {
	Title  string  `json:"title"`
	Impact float64 `json:"impact"`
}

// Catalog is the attack-path rules, with the states and outcomes they move
// between.
type Catalog struct {
	License     string             `json:"_license"`
	About       string             `json:"_about"`
	States      map[string]string  `json:"states"`
	Outcomes    map[string]Outcome `json:"outcomes"`
	StateImpact map[string]float64 `json:"state_impact"`
	Rules       []Rule             `json:"rules"`
}

// knownKinds are the finding kinds each lens can give a rule. The lens
// constants keep them in step with the lenses; the few kinds the engine
// derives itself are named here (gather).
var knownKinds = map[string][]string{
	"dangling": {lens.DanglingConfirmed, lens.DanglingClaimable, lens.DanglingExpired, lens.DanglingExpiring},
	"domains":  {lens.DomainExpired, lens.DomainZoneTransfer, kindUnlockedExpiring},
	"email": {lens.EmailNoDMARC, lens.EmailSPFPermissive, lens.EmailDMARCMonitor, lens.EmailNoSPF,
		lens.EmailParked},
	"lookalikes": {kindClone, kindLookalikeMail, lens.LookalikeOther},
	"exposure": {"remote_access", "network_gateways", "management", "ci_cd", "hosting_panels", "monitoring",
		"login_pages", "webmail", "databases", "cluster_management", "file_sharing", "url_credentials", "internal_details_in_dns",
		lens.ExposureUnsupported, lens.ExposurePublicBucket, lens.ExposureFiles, lens.ExposureLeaked,
		lens.ExposurePlaintextForm},
	"vulns":    {kindKnownExploited, kindCVE},
	"headers":  {lens.HeaderLoginUnhardened, lens.HeaderNoHTTPSRedirect, lens.HeaderInsecureCookie},
	"certs":    {lens.CertExpired, lens.CertSelfIssued, lens.CertMismatch},
	"contacts": {kindPeople, kindMailboxes},
	"network":  {kindOwnNetwork},
	"vendors":  {kindDeclaredSubprocessor},
	"apps":     {kindMobileApp},
	"web":      {kindStatusPage},
}

// The kinds the engine derives from the lenses' answers.
const (
	kindUnlockedExpiring = "unlocked_expiring"
	kindClone            = "clone"
	kindLookalikeMail    = "mail"
	kindKnownExploited   = "known_exploited"
	kindCVE              = "cve"
	kindPeople           = "people"
	// kindMailboxes is the contacts finding when it knows mailboxes but no
	// person: what a lure could reach is a role address, not a named person
	kindMailboxes  = "mailboxes"
	kindOwnNetwork = "own_network"
	// the third parties the organization's own subprocessor lists name, its
	// mobile apps, and its status pages
	kindDeclaredSubprocessor = "declared_subprocessor"
	kindMobileApp            = "mobile_app"
	kindStatusPage           = "status_page"
)

var techniqueID = regexp.MustCompile(`^(T\d{4}(\.\d{3})?|TA\d{4})$`)

var loadCatalog = sync.OnceValues(func() (Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(semantics.File("attack_rules.json"), &c); err != nil {
		return c, fmt.Errorf("attack_rules.json: %w", err)
	}
	return c, validate(c)
})

// Rules returns the attack-path catalog.
func Rules() (Catalog, error) { return loadCatalog() }

// validate checks a catalog: every rule well formed, reading kinds the
// lenses give, and moving between known states and outcomes.
func validate(c Catalog) error {
	ids := map[string]bool{}
	numbers := map[int]bool{}
	for _, r := range c.Rules {
		switch {
		case r.ID == "" || ids[r.ID]:
			return fmt.Errorf("rule %q: missing or repeated id", r.ID)
		case r.Number < 1 || numbers[r.Number]:
			return fmt.Errorf("rule %s: missing or repeated number", r.ID)
		case r.Title == "" || r.Tactic == "" || r.Plain == "" || r.Fix == "":
			return fmt.Errorf("rule %s: title, tactic, plain and fix are required", r.ID)
		case !slices.Contains([]string{GroupWayIn, GroupMovingOn, GroupOutcome}, r.Group):
			return fmt.Errorf("rule %s: unknown group %q", r.ID, r.Group)
		case len(r.Techniques) == 0:
			return fmt.Errorf("rule %s: no technique", r.ID)
		}
		ids[r.ID], numbers[r.Number] = true, true

		for _, t := range r.Techniques {
			if !techniqueID.MatchString(t.ID) || t.Name == "" {
				return fmt.Errorf("rule %s: technique %q is not an ATT&CK ID with a name", r.ID, t.ID)
			}
		}
		if _, state := c.States[r.LeadsTo]; !state {
			if _, outcome := c.Outcomes[r.LeadsTo]; !outcome {
				return fmt.Errorf("rule %s: leads to unknown %q", r.ID, r.LeadsTo)
			}
		}
		for _, s := range append(slices.Clone(r.NeedsAll), r.NeedsAny...) {
			if _, ok := c.States[s]; !ok {
				return fmt.Errorf("rule %s: needs unknown state %q", r.ID, s)
			}
		}
		needs := len(r.NeedsAll) + len(r.NeedsAny)
		if (r.Group == GroupWayIn && needs > 0) || (r.Group == GroupMovingOn && needs == 0) {
			return fmt.Errorf("rule %s: a way in needs nothing, and moving on needs a state", r.ID)
		}
		if len(r.Reads) == 0 && len(r.NeedsAll) < 2 {
			return fmt.Errorf("rule %s: a rule that reads nothing must join two states", r.ID)
		}
		if len(r.Reads) > 0 && !strings.Contains(r.Plain, "{examples}") {
			return fmt.Errorf("rule %s: plain does not say what the finding names ({examples})", r.ID)
		}
		for _, rd := range r.Reads {
			kinds, ok := knownKinds[rd.Lens]
			if !ok {
				return fmt.Errorf("rule %s: unknown lens %q", r.ID, rd.Lens)
			}
			if _, ok := likelihoodRank[rd.Likelihood]; !ok {
				return fmt.Errorf("rule %s: unknown likelihood %q", r.ID, rd.Likelihood)
			}
			for _, k := range rd.Kinds {
				if !slices.Contains(kinds, k) {
					return fmt.Errorf("rule %s: lens %s gives no kind %q", r.ID, rd.Lens, k)
				}
			}
		}
	}
	for s := range c.States {
		if _, ok := c.StateImpact[s]; !ok {
			return fmt.Errorf("state %s has no impact", s)
		}
	}
	return nil
}
