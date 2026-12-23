// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"sync"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// The lens rules say how the lenses walk controlled assets.
var lensRulesJSON = semantics.File("lens.json")

type lensRules struct {
	License string `json:"_license"`
	About   string `json:"_about"`
	// SkipHostedURLs are the lenses whose footprint walk leaves out URLs
	// reached from a host name; see lens.json's _about.
	SkipHostedURLs []string            `json:"skip_hosted_urls"`
	Focus          map[string][]string `json:"focus"`
	// VendorKinds are, by relation label, the vendors lens headings for the
	// parties third_party relations name; see lens.json's _about.
	VendorKinds map[string]string `json:"vendor_kinds"`
	// VendorOrder are the vendors lens headings, or how they start, by how
	// much the subject depends on what they name.
	VendorOrder []string `json:"vendor_order"`
	// ContactMailboxKind is the heading of a party known only by the mail
	// domain of a contact on the subject's own registrations.
	ContactMailboxKind string `json:"contact_mailbox_kind"`
	// Crawled bounds what the lenses read of the pages stored for a host.
	Crawled crawledLimits `json:"crawled"`
}

// crawledLimits bound what the lenses read of the pages stored for a host;
// see lens.json's _about.
type crawledLimits struct {
	// PagesPerHost is how many of a host's URLs are read for their stored
	// answers.
	PagesPerHost int `json:"pages_per_host"`
	// ProductPages is how many of a host's URLs are read for the software
	// their answers name.
	ProductPages int `json:"product_pages"`
	// ScriptExamples is how many example script URLs are kept for a source.
	ScriptExamples int `json:"script_examples"`
}

var loadLensRules = sync.OnceValue(func() lensRules {
	var r lensRules
	if err := graph.DecodeStrict(lensRulesJSON, &r); err != nil {
		panic("lens.json: " + err.Error())
	}
	if c := r.Crawled; c.PagesPerHost < 1 || c.ProductPages < 1 || c.ScriptExamples < 1 {
		panic("lens.json: crawled pages_per_host, product_pages and script_examples must be at least 1")
	}
	if len(r.VendorOrder) == 0 {
		panic("lens.json: vendor_order is required")
	}
	if r.ContactMailboxKind == "" {
		panic("lens.json: contact_mailbox_kind is required")
	}

	return r
})

// skipsHostedURLs reports whether a lens's footprint walk leaves out URLs
// reached from a host name.
var skipsHostedURLs = func(name string) bool {
	for _, n := range loadLensRules().SkipHostedURLs {
		if n == name {
			return true
		}
	}
	return false
}

// vendorKindOf returns the vendors lens heading lens.json gives the parties
// a third_party relation with label names, or "" for the heading of its
// purpose.
func vendorKindOf(label string) string {
	return loadLensRules().VendorKinds[label]
}

// lensFocus returns the asset types a lens reads from its footprint, or nil
// when it reads every type. Tests replace it to compare with unfocused walks.
var lensFocus = func(name string) []string {
	return loadLensRules().Focus[name]
}

// footprintFocusTypes returns the types a focused walk admits and follows:
// the targets and every type that can lead to one of them.
func footprintFocusTypes(relations []graph.RelationshipSchema, meaning graph.MeaningFunc,
	targets []string) map[string]bool {
	out := footprintExpansionTypes(relations, meaning, targets)
	for _, t := range targets {
		out[t] = true
	}

	return out
}
