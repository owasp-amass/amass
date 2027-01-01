// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v6/internal/attack"
	"github.com/owasp-amass/amass/v6/internal/explore"
	"github.com/owasp-amass/amass/v6/internal/export"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
	lenscli "github.com/owasp-amass/amass/v6/internal/lens/cli"
)

// The Reports page shows what the lenses give as tables, and the Assets
// page the inventory of a subject. Both only read.

const (
	// webReportRows bounds the rows of one table, and webMostAssets the
	// assets one answer lists.
	webReportRows = 10000
	webMostAssets = 50000
)

// webSubject is the domain or organization an answer is about, or the
// assets it could be when the text the user gave names several.
type webSubject struct {
	Subject    string              `json:"subject"`
	ID         string              `json:"id"`
	Type       string              `json:"type"`
	Candidates []explore.SearchHit `json:"candidates,omitempty"`
}

type webReportAnswer struct {
	webSubject
	*lens.ReportView
}

// webReport gives one report of a subject; other is the second subject of
// one that compares two.
func (v *VizLinks) webReport(ctx context.Context, l vizLink, name, subject, other string) (webReportAnswer, error) {
	root, out, err := v.webRoot(ctx, subject)
	if err != nil || len(out.Candidates) > 0 {
		return webReportAnswer{webSubject: out}, err
	}

	g := v.reading(ctx)
	run := func() (lens.ReportView, error) {
		var report any
		var err error
		if name == lens.LensCoverage {
			report, err = v.runCoverage(ctx, g, l, root)
		} else {
			report, err = v.runReport(ctx, g, name, root, other)
		}
		if err != nil {
			return lens.ReportView{}, err
		}
		return lens.ViewReport(name, report, webReportRows)
	}
	var view lens.ReportView
	if name == lens.LensCoverage {
		// it also depends on the enumerations made, and on who asks
		view, err = run()
	} else {
		view, err = v.keptReport(ctx, g, name, root, other, run)
	}
	return webReportAnswer{webSubject: out, ReportView: &view}, err
}

func (v *VizLinks) webRoot(ctx context.Context, subject string) (graph.Asset, webSubject, error) {
	root, candidates, err := lensRoot(ctx, v.Runner, subject)
	return root, webSubject{Subject: graph.AssetLabel(root), ID: root.ID, Type: root.Type, Candidates: candidates}, err
}

// runReport runs the lens a report shows.
func (v *VizLinks) runReport(ctx context.Context, g graph.Graph, name string, root graph.Asset,
	other string) (any, error) {
	schema := v.Runner.Catalog
	switch name {
	case "findings":
		plan, err := attack.Plan(ctx, g, schema, root, lens.LensLimits{})
		if err != nil {
			return nil, err
		}
		plan.ResolveFindings(ctx, g)
		rules, err := attack.Rules()
		if err != nil {
			return nil, err
		}
		found, err := export.MostSevere(plan.ExportFindings(rules, time.Now()), "")
		if err != nil {
			return nil, err
		}
		out := map[string]any{"findings": v.keepFindings(root, found)}
		// what could not be read, or not to the end, is missing from them
		unread, partial := plan.Unread()
		if missing := append(unread, partial...); len(missing) > 0 {
			out["truncated"], out["reason"] = true, "these reports could not be read in full: "+strings.Join(missing, ", ")
		}
		return out, nil
	case lens.LensThirdParty:
		return lenscli.FindVendors(ctx, g, root, lens.LensLimits{})
	case "family":
		if root.Type == "Organization" {
			domain, err := lenscli.WebsiteDomain(ctx, g, root)
			if err != nil {
				return nil, err
			}
			if root, err = resolveSubject(ctx, g, domain); err != nil {
				return nil, err
			}
		}
		return lens.FindOrganizationFamily(ctx, g, root)
	}

	l, ok := lens.SubjectLensNamed(name)
	if !ok {
		return nil, fmt.Errorf("there is no report %q", name)
	}
	var opts lens.Options
	if l.NeedsOther {
		if strings.TrimSpace(other) == "" {
			return nil, errors.New("name the domain or organization to compare it with")
		}
		second, candidates, err := lensRoot(ctx, v.Runner, other)
		if err != nil {
			return nil, err
		}
		if len(candidates) > 0 {
			return nil, fmt.Errorf("several assets match %q; write its whole name", other)
		}
		opts.Other = second
	}
	return l.Find(ctx, g, schema, root, opts)
}

// webCoverageExamples bounds the assets a gap lists on the page.
const webCoverageExamples = 500

// runCoverage says what is not known yet, for the operator with the domains
// that were never enumerated.
func (v *VizLinks) runCoverage(ctx context.Context, g graph.Graph, l vizLink, root graph.Asset) (any, error) {
	opts := lens.CoverageOptions{Examples: webCoverageExamples}
	if v.webAccess(l).Operator && v.Operator.Collect != nil {
		opts.Enumerated = v.enumerated()
	}
	return lens.FindCoverage(ctx, g, v.Runner.Catalog, root, lens.LensLimits{}, opts)
}

// webAssetList is the inventory of a subject.
type webAssetList struct {
	webSubject
	Owner  string         `json:"owner,omitempty"`
	Kinds  map[string]int `json:"kinds"`
	Assets []webAsset     `json:"assets"`
	// Total is how many there are when not all are listed, and Partial why
	// the inventory is not whole.
	Total   int    `json:"total,omitempty"`
	Partial string `json:"partial,omitempty"`
}

// webAsset is an export's record without what every one repeats.
type webAsset struct {
	Kind        string   `json:"kind"`
	Asset       string   `json:"asset"`
	ID          string   `json:"id,omitempty"`
	Addresses   []string `json:"addresses,omitempty"`
	FirstStored string   `json:"first_stored,omitempty"`
	LastSeen    string   `json:"last_seen,omitempty"`
	Version     string   `json:"version,omitempty"`
	Expires     string   `json:"expires,omitempty"`
}

func (v *VizLinks) webAssets(ctx context.Context, subject string) (webAssetList, error) {
	root, about, err := v.webRoot(ctx, subject)
	out := webAssetList{webSubject: about, Kinds: map[string]int{}, Assets: []webAsset{}}
	if err != nil || len(about.Candidates) > 0 {
		return out, err
	}
	r, err := lens.FindInventory(ctx, v.reading(ctx), v.Runner.Catalog, root, lens.LensLimits{})
	if err != nil {
		return out, err
	}
	if r.Truncated {
		out.Partial = r.Reason
	}
	for _, a := range r.ExportAssets(v.now()) {
		out.Kinds[a.Kind]++
		if out.Owner == "" {
			out.Owner = a.Owner
		}
		if len(out.Assets) == webMostAssets {
			out.Total++
			continue
		}
		out.Assets = append(out.Assets, webAsset{Kind: a.Kind, Asset: a.Asset, ID: a.AssetID, Addresses: a.Addresses,
			FirstStored: a.FirstStored, LastSeen: a.LastSeen, Version: a.Version, Expires: a.Expires})
	}
	if out.Total > 0 {
		out.Total += len(out.Assets)
	}
	return out, nil
}

// webReports are the requests that read a subject for these pages and
// the Exports page.
func (v *VizLinks) webReports(ctx context.Context, l vizLink, request string, q url.Values) (any, error) {
	ctx, cancel := context.WithTimeout(lens.WithUnvetted(lens.WithAdmitted(ctx, v.Journal.AdmittedDomains()),
		v.Journal.UnvettedDomains()), attackTimeout)
	defer cancel()
	switch request {
	case "assets":
		return v.webAssets(ctx, q.Get("subject"))
	case "export_file":
		return v.webExportFile(ctx, q)
	case "report":
		return v.webReport(ctx, l, q.Get("name"), q.Get("subject"), q.Get("other"))
	}
	return webReportMenu(), nil
}

// webReportItem is a report as the page's menu lists it.
type webReportItem struct {
	Name       string `json:"name"`
	Title      string `json:"title"`
	Part       string `json:"part"`
	About      string `json:"about"`
	NeedsOther bool   `json:"needs_other,omitempty"`
}

func webReportMenu() []webReportItem {
	var out []webReportItem
	for _, r := range lens.ReportRules() {
		out = append(out, webReportItem{Name: r.Lens, Title: r.Title, Part: r.Part, About: r.About,
			NeedsOther: r.NeedsOther})
	}
	return out
}
