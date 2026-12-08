// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// domainStandingRules tell a benched registered domain; see
// semantics/domain_standing.json.
type domainStandingRules struct {
	License       string   `json:"_license"`
	About         string   `json:"_about"`
	ExpiryFields  []string `json:"expiry_fields"`
	CreatedFields []string `json:"created_fields"`
	HeldStatuses  []string `json:"held_statuses"`
	held          map[string]string
}

var loadDomainStandingRules = sync.OnceValue(func() domainStandingRules {
	var r domainStandingRules
	dec := json.NewDecoder(bytes.NewReader(semantics.File("domain_standing.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		panic("domain_standing.json: " + err.Error())
	}
	if len(r.ExpiryFields) == 0 || len(r.CreatedFields) == 0 || len(r.HeldStatuses) == 0 {
		panic("domain_standing.json: expiry_fields, created_fields and held_statuses are required")
	}
	r.held = make(map[string]string, len(r.HeldStatuses))
	for _, s := range r.HeldStatuses {
		r.held[heldStatusKey(s)] = s
	}
	return r
})

// heldStatusKey is a registry status in lower case with only its letters,
// and without the link to its explanation registries add (clientHold
// https://icann.org/epp#clientHold).
func heldStatusKey(s string) string {
	s = strings.ToLower(s)
	if i := strings.Index(s, "http"); i >= 0 {
		s = s[:i]
	}
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// BenchedSignalPrefix opens the signal that says why a domain is benched,
// among a candidate's or an expansion's signals.
const BenchedSignalPrefix = "benched: "

// BenchedDomain reports why the registered domain is benched, or "" when it
// is not: its stored registration expired, a registry status holds it, or
// its web page is a parking or for-sale page. With admitted set, a
// registration created after that day benches it too: the name was dropped
// and registered again since it was admitted. What is not stored says
// nothing, so a domain with no registration record and no page is not
// benched. Read-only.
func BenchedDomain(ctx context.Context, g graph.Graph, domain string, admitted time.Time) (string, error) {
	resolver, ok := g.(graph.AssetResolver)
	if !ok {
		return "", nil
	}
	res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: domain}, 2)
	if err != nil || len(res.Candidates) == 0 {
		return "", nil
	}
	fqdn := res.Candidates[0].Asset

	if why, err := benchedRegistration(ctx, g, fqdn, admitted, time.Now()); why != "" || err != nil {
		return why, err
	}
	return parkedPage(ctx, g, fqdn)
}

// benchedRegistration reads the domain's newest registration record.
func benchedRegistration(ctx context.Context, g graph.Graph, fqdn graph.Asset, admitted, now time.Time) (string, error) {
	regs, err := g.Edges(ctx, fqdn.ID, "out", "registration", time.Time{})
	if err != nil {
		return "", err
	}
	var rec graph.Asset
	for _, e := range regs {
		a, err := g.GetAsset(ctx, e.ToID)
		if err != nil || a.Type != "DomainRecord" {
			continue
		}
		if rec.ID == "" || a.LastSeen.After(rec.LastSeen) {
			rec = a
		}
	}
	if rec.ID == "" {
		return "", nil
	}

	rules := loadDomainStandingRules()
	for _, f := range rules.ExpiryFields {
		if t, ok := parseRecordDate(graph.ContentString(rec, f)); ok && t.Before(now) {
			return fmt.Sprintf("its registration expired %s", t.Format("2006-01-02")), nil
		}
	}
	for _, s := range contentStrings(rec, "status") {
		if held, ok := rules.held[heldStatusKey(s)]; ok {
			return fmt.Sprintf("its registry status is %s", held), nil
		}
	}
	if !admitted.IsZero() {
		for _, f := range rules.CreatedFields {
			if t, ok := parseRecordDate(graph.ContentString(rec, f)); ok && t.After(admitted) {
				return fmt.Sprintf("it was registered again on %s, after it was admitted on %s",
					t.Format("2006-01-02"), admitted.Format("2006-01-02")), nil
			}
		}
	}

	return "", nil
}

// parkedPage reports a parking or for-sale page on the domain or its www
// name, read from the pages the HTTP probes stored.
func parkedPage(ctx context.Context, g graph.Graph, fqdn graph.Asset) (string, error) {
	def, ok := firstSignal(matchParkedPage)
	if !ok {
		return "", nil
	}
	names := []graph.Asset{fqdn}
	if resolver, ok := g.(graph.AssetResolver); ok {
		www := "www." + graph.FQDNName(fqdn)
		if res, err := resolver.ResolveAsset(ctx, graph.AssetSelector{Type: "FQDN", Field: "name", Value: www}, 2); err == nil &&
			len(res.Candidates) > 0 {
			names = append(names, res.Candidates[0].Asset)
		}
	}

	for _, n := range names {
		ports, err := g.Edges(ctx, n.ID, "out", "port", time.Time{})
		if err != nil {
			return "", err
		}
		for _, p := range ports {
			svc, err := g.GetAsset(ctx, p.ToID)
			if err != nil || svc.Type != "Service" {
				continue
			}
			page := strings.ToLower(graph.ContentString(svc, "output"))
			for _, phrase := range def.Params.Phrases {
				if phrase = strings.ToLower(phrase); phrase != "" && strings.Contains(page, phrase) {
					return fmt.Sprintf("its page is a parking or for-sale page (%q)", phrase), nil
				}
			}
		}
	}

	return "", nil
}
