// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package edgar

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
)

// mergerRules are edgar_merger_forms.json.
type mergerRules struct {
	License    string                `json:"_license"`
	About      string                `json:"_about"`
	ListSource string                `json:"list_source"`
	FormSource string                `json:"form_source"`
	YearsBack  int                   `json:"years_back"`
	MaxFilings int                   `json:"max_filings"`
	MaxPerForm int                   `json:"max_per_form"`
	Forms      map[string]mergerForm `json:"forms"`
}

// mergerForm is a form filed about mergers. A filing of a form with Items
// counts only when it reports one of them.
type mergerForm struct {
	About  string   `json:"about"`
	Source string   `json:"source"`
	Items  []string `json:"items"`
}

var loadMergerRules = sync.OnceValue(func() mergerRules {
	var r mergerRules
	dec := json.NewDecoder(bytes.NewReader(semantics.File("edgar_merger_forms.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		panic("edgar_merger_forms.json: " + err.Error())
	}
	if !strings.HasPrefix(r.ListSource, "https://") || !strings.HasPrefix(r.FormSource, "https://") ||
		r.YearsBack < 1 || r.MaxFilings < 1 || r.MaxPerForm < 1 || len(r.Forms) == 0 {
		panic("edgar_merger_forms.json: list_source, form_source, limits and forms are required")
	}
	for name, f := range r.Forms {
		if name == "" || f.About == "" || !strings.HasPrefix(f.Source, "https://") {
			panic("edgar_merger_forms.json: a form needs its type, about and source: " + name)
		}
	}
	return r
})

// mergerFilings returns the filer's recent filings of the merger-related
// forms, newest first, within the limits of the rules. Their URLs are left
// for the caller to add.
func mergerFilings(sub *submissions, now time.Time) []graph.MergerFiling {
	r := sub.Filings.Recent
	n := len(r.Form)
	if len(r.AccessionNumber) != n || len(r.FilingDate) != n {
		return nil // parallel arrays must align
	}

	rules := loadMergerRules()
	since := now.AddDate(-rules.YearsBack, 0, 0).Format(time.DateOnly)
	perForm := map[string]int{}
	var out []graph.MergerFiling
	// The recent filings are listed newest first.
	for i, name := range r.Form {
		if len(out) == rules.MaxFilings {
			break
		}

		form, ok := rules.Forms[name]
		if !ok || perForm[name] == rules.MaxPerForm || r.AccessionNumber[i] == "" {
			continue
		}
		// Without the item numbers, a form filed for many reasons says nothing.
		if len(form.Items) > 0 && (len(r.Items) != n || !reportsItem(r.Items[i], form.Items)) {
			continue
		}
		date := r.FilingDate[i]
		if _, err := time.Parse(time.DateOnly, date); err != nil || date < since {
			continue
		}

		perForm[name]++
		out = append(out, graph.MergerFiling{Form: name, About: form.About, Date: date,
			Accession: r.AccessionNumber[i]})
	}
	return out
}

// reportsItem reports whether a filing's item numbers ("2.01,9.01") include
// one of the wanted.
func reportsItem(items string, wanted []string) bool {
	return slices.ContainsFunc(strings.Split(items, ","), func(item string) bool {
		return slices.Contains(wanted, strings.TrimSpace(item))
	})
}

// storeMergerFilings stores each merger-related filing as a property of the
// filer's CIK. The list also holds what others filed about the company and
// does not say who filed, so a filing is a lead for a person to read: no
// other company is stored or related because of one, and the scope is left
// as it is.
func (h *filings) storeMergerFilings(e *et.Event, ident *dbt.Entity, cik string, sub *submissions) {
	if ident == nil {
		return
	}

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	stored := 0
	for _, f := range mergerFilings(sub, time.Now()) {
		f.URL = h.indexURL(cik, f.Accession)
		value, err := graph.EncodeProperty(f)
		if err != nil {
			continue
		}
		if support.AddProperty(ctx, e.Session, ident, graph.MergerFilingProperty, value, h.plugin.source) != "" {
			stored++
		}
	}
	if stored > 0 {
		e.Session.Log().Info("merger-related filings stored", "cik", cik, "count", stored,
			slog.Group("plugin", "name", h.plugin.name, "handler", h.name))
	}
}
