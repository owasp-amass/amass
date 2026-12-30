// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package aim

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/export"
	"github.com/owasp-amass/amass/v6/internal/export/faraday"
	"github.com/owasp-amass/amass/v6/internal/export/sysreptor"
	"github.com/owasp-amass/amass/v6/internal/export/targets"
	"github.com/owasp-amass/amass/v6/internal/export/ticket"
	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
)

// ScopedFindings reads the findings of root and holds them to the
// request's scope, when there is one: it gives the findings kept, what
// was left out, and what to say when a lens did not finish. The scope
// is judged with what the inventory knows of where each name points, so
// the inventory is read only when there is a scope.
func ScopedFindings(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req Request) ([]export.Finding, []targets.Left, []string, error) {
	findings, named, partial, err := namedFindings(ctx, g, schema, root, req.Limits)
	if err != nil || req.Scope == nil {
		return findings, nil, partial, err
	}
	if req.Scope.NamesSystems() {
		ctx = lens.WithOrigins(ctx)
	}
	r, err := lens.FindInventory(ctx, g, schema, root, req.Limits)
	if err != nil {
		return nil, nil, nil, err
	}
	kept, _, left := inScope(findings, named, targets.NewJudge(r.Held, targets.Options{Scope: req.Scope,
		Origins: r.Origins}))
	return kept, left, partial, nil
}

// reportTickets reads the findings of root, holds them to the request's
// scope, and groups those at least as severe as it asks for as a report
// tool takes them: one for each kind of finding and each known
// vulnerability, listing the assets it affects. It also says how many
// findings they were made from.
func reportTickets(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req Request) ([]ticket.Ticket, int, []targets.Left, []string, error) {
	findings, left, partial, err := ScopedFindings(ctx, g, schema, root, req)
	if err != nil {
		return nil, 0, nil, nil, err
	}
	least := req.MinSeverity
	if strings.TrimSpace(least) == "" {
		least = export.SeverityInfo
	}
	tickets, _, err := ticket.Tickets(root.Type, graph.AssetLabel(root), findings, least)
	return tickets, len(findings), left, partial, err
}

// SysReptorFindings makes the findings of root as SysReptor takes them,
// one for each kind of finding and each known vulnerability: the file
// its command line reads, and the findings themselves for whoever adds
// them to a project.
func SysReptorFindings(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req Request) (Made, []sysreptor.Finding, error) {
	tickets, from, left, partial, err := reportTickets(ctx, g, schema, root, req)
	if err != nil {
		return Made{}, nil, err
	}
	findings := sysreptor.Build(tickets)
	by, kinds := map[string]int{}, map[string]int{}
	for _, t := range tickets {
		by[t.Severity]++
		kinds[t.Severity+" "+t.Title]++
	}
	return Made{Write: func(w io.Writer) error { return sysreptor.Write(w, findings) },
		Holds: fmt.Sprintf("SysReptor findings for %s: %d (high %d, medium %d, low %d, info %d), from %d findings of "+
			"Amass", graph.AssetLabel(root), len(findings), by[export.SeverityHigh], by[export.SeverityMedium],
			by[export.SeverityLow], by[export.SeverityInfo], from), Left: leftOut(left), Partial: partial,
		Kinds: kinds}, findings, nil
}

// FaradayReport makes the findings of root as Faraday holds them, each
// a vulnerability of the host or the service it is about: the CSV its
// importer reads, and the report itself for whoever sends it to a
// workspace. A finding about no host has no place there, and is counted
// as left out.
func FaradayReport(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req Request) (Made, faraday.Report, error) {
	findings, left, partial, err := ScopedFindings(ctx, g, schema, root, req)
	if err != nil {
		return Made{}, faraday.Report{}, err
	}
	if findings, err = export.MostSevere(findings, req.MinSeverity); err != nil {
		return Made{}, faraday.Report{}, err
	}
	report := faraday.Build(findings, export.Identify(root.Type, graph.AssetLabel(root), findings))
	hosts, services, vulnerabilities := report.Counts()
	var more []string
	if report.NoHost > 0 {
		more = []string{fmt.Sprintf("%d about no host, which Faraday has no place for", report.NoHost)}
	}
	return Made{Write: report.WriteCSV, Holds: fmt.Sprintf("Faraday CSV for %s: hosts %d, services %d, "+
		"vulnerabilities %d, from %d findings of Amass", graph.AssetLabel(root), hosts, services, vulnerabilities,
		len(findings)), Left: leftOut(left, more...), Partial: partial, Kinds: findingKinds(findings)}, report, nil
}

// findingKinds counts findings by "severity title".
func findingKinds(findings []export.Finding) map[string]int {
	out := map[string]int{}
	for _, f := range findings {
		out[f.Severity+" "+f.Title]++
	}
	return out
}
