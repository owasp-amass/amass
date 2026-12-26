// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"cmp"
	"context"
	"slices"
)

// MergerFilingProperty, on an SEC CIK Identifier, is one filing of a form
// that companies file about a merger, a tender offer or a large holding
// (MergerFiling).
const MergerFilingProperty = "merger_filing"

// MergerFiling is one filing of a merger-related form.
type MergerFiling struct {
	Form      string `json:"form"`            // the form type, "DEFM14A"
	About     string `json:"about,omitempty"` // what the form is for, in plain words
	Date      string `json:"date"`            // the filing date, "2026-10-05"
	Accession string `json:"accession"`
	URL       string `json:"url,omitempty"`
}

// MergerFilings returns the merger-related filings stored on an SEC CIK
// Identifier, the latest first.
func MergerFilings(ctx context.Context, g Graph, id string) ([]MergerFiling, error) {
	out, err := records(ctx, g, id, MergerFilingProperty, func(f MergerFiling) bool { return f.Form != "" && f.Date != "" })
	slices.SortFunc(out, func(a, b MergerFiling) int {
		return cmp.Or(cmp.Compare(b.Date, a.Date), cmp.Compare(a.Form, b.Form), cmp.Compare(a.Accession, b.Accession))
	})
	return out, err
}
