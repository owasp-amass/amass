// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package aim makes what aims other tools at a subject, for the command
// line and for an assistant alike: a target list, the same targets as an
// Nmap XML file, a Burp scope or a ZAP context, the findings as an
// ATT&CK Navigator layer, and the assets and findings as a BloodHound
// graph, and the findings as a pentest report tool takes them. Each is
// held to the engagement's scope when there is one. It reads the Asset
// Database only and sends nothing anywhere: what is made is written, or
// sent, by whoever asked.
package aim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/afmt"
	"github.com/owasp-amass/amass/v5/internal/attack"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/bloodhound"
	"github.com/owasp-amass/amass/v5/internal/export/burp"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/export/faraday"
	"github.com/owasp-amass/amass/v5/internal/export/navigator"
	"github.com/owasp-amass/amass/v5/internal/export/nmap"
	"github.com/owasp-amass/amass/v5/internal/export/sysreptor"
	"github.com/owasp-amass/amass/v5/internal/export/targets"
	"github.com/owasp-amass/amass/v5/internal/export/ticket"
	"github.com/owasp-amass/amass/v5/internal/export/wordlist"
	"github.com/owasp-amass/amass/v5/internal/export/zap"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// What a subject's targets are written as.
const (
	List = "list"
	Nmap = "nmap"
	Burp = "burp"
	ZAP  = "zap"
)

// Formats lists what targets can be written as.
func Formats() []string { return []string{List, Nmap, Burp, ZAP} }

// The pentest report tools findings are written for.
const (
	SysReptor = sysreptor.Name
	Faraday   = faraday.Name
)

// ReportTools lists the pentest report tools findings are written for.
func ReportTools() []string { return []string{SysReptor, Faraday} }

// Request says what of a subject to make, and what holds it.
type Request struct {
	// Include narrows what is made to the kinds it names, Own keeps only
	// the addresses the subject holds itself, and Since leaves out a
	// service last seen before it (zero keeps every service).
	Include string
	Own     bool
	Since   time.Time
	// MinSeverity is the least severe finding a report tool is given;
	// empty is every finding.
	MinSeverity string
	// Scope is the engagement's scope; nil allows everything.
	Scope  *engagement.Scope
	Limits lens.LensLimits
	// Command is the command that asked, which an Nmap file records.
	Command string
}

// Made is what was made: how to write it, what it holds in a line, and
// what there is to say about it.
type Made struct {
	Write func(io.Writer) error
	Holds string
	// Left is what was left out, each as "3 of a reason"; Notes are whole
	// lines about what a tool cannot be told; and Partial says which
	// reading stopped early, so that what was made may lack something.
	Left, Notes, Partial []string
	// Kinds counts what a report holds by "severity title", for a summary
	// given without the file.
	Kinds map[string]int
}

// ReadScope reads the engagement's scope file at path; no path is no
// scope, which allows everything. A file that cannot be read is an
// error, and so is an engagement that has not started or is over at
// now: the scope is then returned with the error.
func ReadScope(path string, now time.Time) (*engagement.Scope, error) {
	if path == "" {
		return nil, nil
	}
	s, err := engagement.Read(path)
	if err != nil {
		return nil, err
	}
	return s, s.Open(now)
}

// CheckKinds refuses a format targets are not written as, and what
// include asks for that the format does not hold: a list holds every
// kind of target, a Burp scope and a ZAP context names and addresses,
// and an Nmap file services and nothing else.
func CheckKinds(format, include string) error {
	switch format {
	case List, Burp, ZAP:
	case Nmap:
		if include != "" {
			return errors.New("an Nmap file holds services: -include is not for it")
		}
		return nil
	default:
		return fmt.Errorf("targets are written as %s, not as %q", strings.Join(Formats(), ", "), format)
	}
	kinds, err := targets.Options{Include: include}.Included()
	if err != nil || format == List {
		return err
	}
	for _, kind := range kinds {
		if kind != targets.Names && kind != targets.Addresses {
			return fmt.Errorf("-include %q: a Burp scope and a ZAP context hold %s and %s", kind, targets.Names,
				targets.Addresses)
		}
	}
	return nil
}

// Targets makes what root holds as what another tool is aimed with: a
// list, a target to a line, of names or of what the request includes;
// or the same targets as an Nmap XML file, a Burp scope or a ZAP
// context.
func Targets(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset, format string,
	req Request) (Made, error) {
	if err := CheckKinds(format, req.Include); err != nil {
		return Made{}, err
	}
	opt := targets.Options{Include: req.Include, Own: req.Own, Since: req.Since, Scope: req.Scope}
	if format == Nmap {
		opt.Include = targets.Services
	}
	if req.Scope.NamesSystems() {
		ctx = lens.WithOrigins(ctx)
	}
	r, err := lens.FindInventory(ctx, g, schema, root, req.Limits)
	if err != nil {
		return Made{}, err
	}
	var partial []string
	if r.Truncated {
		partial = append(partial, fmt.Sprintf("What was written is partial: the lens stopped early (%s)", r.Reason))
	}
	opt.Origins = r.Origins
	list, err := targets.Build(r.Held, opt)
	if err != nil {
		return Made{}, err
	}

	subject := graph.AssetLabel(root)
	held := make([]string, len(list.Kinds))
	for i, kind := range list.Kinds {
		held[i] = fmt.Sprintf("%s %d", kind, list.Count[kind])
	}
	out := Made{Write: list.Write, Holds: fmt.Sprintf("Targets for %s: %s", subject, strings.Join(held, ", "))}
	var more []string
	switch format {
	case Nmap:
		if out, more, err = nmapFile(ctx, g, schema, root, req, list); err != nil {
			return Made{}, err
		}
	case Burp:
		s := burp.Build(list.Lines, req.Scope.Excluded())
		out = Made{Write: s.Write, Holds: fmt.Sprintf("Burp scope for %s: include rules %d, exclude rules %d", subject,
			len(s.Include), len(s.Exclude)), Notes: unwritten(s.Unwritten, "Burp has no rule for")}
	case ZAP:
		c := zap.Build("OWASP Amass: "+subject, "Written by amass export zap", list.Lines, req.Scope.Excluded())
		out = Made{Write: c.Write, Holds: fmt.Sprintf("ZAP context for %s: include expressions %d, exclude "+
			"expressions %d", subject, len(c.Includes()), len(c.Excludes())),
			Notes: unwritten(c.Unwritten, "no expression says")}
	}
	out.Left, out.Partial = leftOut(list.Left, more...), append(partial, out.Partial...)
	if list.Provider > 0 {
		out.Notes = append(out.Notes, providerNote(list.Provider, subject))
	}
	if list.Unnamed > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("%d of the addresses have no stored name pointing at them: they "+
			"were found in %s's own networks.", list.Unnamed, subject))
	}
	return out, nil
}

// providerNote warns that a list holds addresses the subject does not
// hold, which only their holder may have scanned.
func providerNote(n int, subject string) string {
	return fmt.Sprintf("%d of the addresses belong to providers (cloud, CDN, hosting) that %s's names point "+
		"at, not to %s: do not scan or test them without the provider's permission; held_only leaves them out.",
		n, subject, subject)
}

// nmapFile makes the Nmap XML file of the list's services, each with
// what the services lens knows of it: its kind, the software identified
// and whether it presented a certificate. It also says what more was
// left out.
func nmapFile(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset, req Request,
	list targets.List) (Made, []string, error) {
	r, err := lens.FindServices(ctx, g, schema, root, req.Limits)
	if err != nil {
		return Made{}, nil, err
	}
	details := make(map[string]nmap.Detail, len(r.Services))
	for _, s := range r.Services {
		detail := nmap.Detail{Type: s.ServiceType, TLS: len(s.Certificates) > 0}
		if len(s.Identified) > 0 {
			detail.Product, detail.Version = s.Identified[0].Product, s.Identified[0].Version
		}
		details[s.Service.ID] = detail
	}
	run := nmap.Build(nmap.Input{Args: req.Command, Version: afmt.Version, At: time.Now(), Endpoints: list.Endpoints,
		Details: details})
	out := Made{Write: run.Write, Holds: fmt.Sprintf("Nmap XML for %s: hosts %d, ports %d", graph.AssetLabel(root),
		run.Hosts, run.Ports)}
	if r.Truncated {
		out.Partial = []string{fmt.Sprintf("What is known of the services is partial: the lens stopped early (%s)",
			r.Reason)}
	}
	var more []string
	if run.Unplaced > 0 {
		more = []string{fmt.Sprintf("%d with no address to list them under", run.Unplaced)}
	}
	return out, more, nil
}

// unwritten says how many out entries of the scope a tool has no way to
// write, when there are any: what they put out is still not included.
func unwritten(n int, why string) []string {
	if n == 0 {
		return nil
	}
	return []string{fmt.Sprintf("%d out entries of the scope are not exclude rules: %s them. What they put out is "+
		"not included either way.", n, why)}
}

// leftOut writes what was left out, each as "3 of a reason", then what
// more was.
func leftOut(left []targets.Left, more ...string) []string {
	out := make([]string, 0, len(left)+len(more))
	for _, l := range left {
		out = append(out, fmt.Sprintf("%d %s", l.Count, l.Reason))
	}
	return append(out, more...)
}

// Findings reads the findings of root, as amass export findings writes
// them, and names a lens that did not finish when one did not: it
// reports fewer findings, so none is then taken to be gone.
func Findings(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) ([]export.Finding, string, error) {
	r, err := attack.Plan(ctx, g, schema, root, limits)
	if err != nil {
		return nil, "", err
	}
	rules, err := attack.Rules()
	if err != nil {
		return nil, "", err
	}
	partial := ""
	for _, run := range r.Lenses {
		if run.Truncated || run.Error != "" {
			partial = run.Lens
			break
		}
	}
	return r.ExportFindings(rules, time.Now()), partial, nil
}

// namedFindings reads the findings of root and what each may be called,
// and says when a lens did not finish.
func namedFindings(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits) ([]export.Finding, []export.Named, []string, error) {
	findings, unfinished, err := Findings(ctx, g, schema, root, limits)
	if err != nil {
		return nil, nil, nil, err
	}
	var partial []string
	if unfinished != "" {
		partial = []string{fmt.Sprintf("The findings are partial: the %s lens did not finish", unfinished)}
	}
	return findings, export.Identify(root.Type, graph.AssetLabel(root), findings), partial, nil
}

// inScope keeps the findings the judge allows, each with what it may be
// called: a finding about a host the scope does not allow is left out
// and counted, and one about no host (an organization, a count of
// people) is kept.
func inScope(findings []export.Finding, named []export.Named, judge targets.Judge) ([]export.Finding,
	[]export.Named, []targets.Left) {
	kept, called := make([]export.Finding, 0, len(findings)), make([]export.Named, 0, len(findings))
	out, unlisted := 0, 0
	for i, f := range findings {
		verdict := engagement.In
		if host := export.HostOf(named[i], f); host != "" {
			verdict = judge.Host(host)
		}
		switch verdict {
		case engagement.In:
			kept, called = append(kept, f), append(called, named[i])
		case engagement.Out:
			out++
		default:
			unlisted++
		}
	}
	var left []targets.Left
	if out > 0 {
		left = append(left, targets.Left{Reason: targets.LeftOut, Count: out})
	}
	if unlisted > 0 {
		left = append(left, targets.Left{Reason: targets.LeftUnlisted, Count: unlisted})
	}
	return kept, called, left
}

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

// Wordlist makes a wordlist of what root holds, for the tools that
// guess: the labels of its names and the segments of the paths of its
// web addresses that the request includes, held to its scope.
func Wordlist(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req Request) (Made, error) {
	opt := wordlist.Options{Include: req.Include}
	if _, err := opt.Included(); err != nil {
		return Made{}, err
	}
	if req.Scope.NamesSystems() {
		ctx = lens.WithOrigins(ctx)
	}
	r, err := lens.FindInventory(ctx, g, schema, root, req.Limits)
	if err != nil {
		return Made{}, err
	}
	var partial []string
	if r.Truncated {
		partial = []string{fmt.Sprintf("The wordlist is partial: the lens stopped early (%s)", r.Reason)}
	}
	list, err := targets.Build(r.Held, targets.Options{Include: targets.Names + "," + targets.URLs, Scope: req.Scope,
		Origins: r.Origins})
	if err != nil {
		return Made{}, err
	}
	names := list.Lines[:list.Count[targets.Names]]
	urls := list.Lines[list.Count[targets.Names]:]
	words, err := wordlist.Build(names, urls, r.Held.Domains, opt)
	if err != nil {
		return Made{}, err
	}
	held := make([]string, len(words.Kinds))
	for i, kind := range words.Kinds {
		held[i] = fmt.Sprintf("%s %d", kind, words.Count[kind])
	}
	var more []string
	for _, why := range []string{wordlist.LeftPerson, wordlist.LeftNoDomain} {
		if n := words.Left[why]; n > 0 {
			more = append(more, fmt.Sprintf("%d %s", n, why))
		}
	}
	return Made{Write: words.Write, Holds: fmt.Sprintf("Wordlist for %s: %s, from %d names and %d web addresses",
		graph.AssetLabel(root), strings.Join(held, ", "), len(names), len(urls)), Left: leftOut(list.Left, more...),
		Partial: partial}, nil
}

// Navigator makes the findings of root as a layer of the ATT&CK
// Navigator: the techniques that what was found opens up, each scored
// by its most severe finding.
func Navigator(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req Request) (Made, error) {
	findings, left, partial, err := ScopedFindings(ctx, g, schema, root, req)
	if err != nil {
		return Made{}, err
	}
	opt := navigator.Options{Subject: graph.AssetLabel(root), SubjectType: root.Type, At: time.Now()}
	if req.Scope != nil {
		opt.Scope = req.Scope.Name
	}
	layer := navigator.Build(findings, opt)
	return Made{Write: layer.Write, Holds: fmt.Sprintf("ATT&CK Navigator layer for %s: techniques %d, from %d findings",
		opt.Subject, layer.Techniques(), len(findings)), Left: leftOut(left), Partial: partial}, nil
}

// BloodHound makes what root holds, and what was found about it, as a
// graph BloodHound ingests: its names, addresses, networks, autonomous
// systems and services with how they connect, and each finding on the
// asset it is about.
func BloodHound(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req Request) (Made, error) {
	opt := bloodhound.Options{Include: req.Include}
	if err := opt.Check(); err != nil {
		return Made{}, err
	}
	r, err := lens.FindInventory(lens.WithOrigins(ctx), g, schema, root, req.Limits)
	if err != nil {
		return Made{}, err
	}
	var partial []string
	if r.Truncated {
		partial = append(partial, fmt.Sprintf("The graph is partial: the lens stopped early (%s)", r.Reason))
	}
	held := targets.Options{Include: strings.Join([]string{targets.Names, targets.Addresses, targets.Networks,
		targets.Services}, ","), Own: req.Own, Since: req.Since, Scope: req.Scope, Origins: r.Origins}
	list, err := targets.Build(r.Held, held)
	if err != nil {
		return Made{}, err
	}
	in := bloodhound.Input{Subject: graph.AssetLabel(root), SubjectType: root.Type, At: time.Now(), Held: r.Held,
		List: list, Origins: r.Origins}
	assets, findings := opt.Reads()
	var left []targets.Left
	if assets {
		left = list.Left
	}
	if findings {
		found, named, unfinished, err := namedFindings(ctx, g, schema, root, req.Limits)
		if err != nil {
			return Made{}, err
		}
		var dropped []targets.Left
		in.Findings, in.Named, dropped = inScope(found, named, targets.NewJudge(r.Held, held))
		left, partial = addLeft(left, dropped), append(partial, unfinished...)
	}
	payload, err := bloodhound.Build(in, opt)
	if err != nil {
		return Made{}, err
	}
	return Made{Write: payload.Write, Holds: fmt.Sprintf("BloodHound graph for %s: nodes %d, edges %d (names %d, "+
		"addresses %d, networks %d, services %d, findings %d)", in.Subject, len(payload.Nodes), len(payload.Edges),
		payload.Count(bloodhound.KindName), payload.Count(bloodhound.KindAddress),
		payload.Count(bloodhound.KindNetwork), payload.Count(bloodhound.KindService),
		payload.Count(bloodhound.KindFinding)), Left: leftOut(left), Partial: partial}, nil
}

// addLeft adds what more was left out to what was, a reason once.
func addLeft(left, more []targets.Left) []targets.Left {
	out := append([]targets.Left{}, left...)
	for _, m := range more {
		at := -1
		for i := range out {
			if out[i].Reason == m.Reason {
				at = i
			}
		}
		if at < 0 {
			out = append(out, m)
			continue
		}
		out[at].Count += m.Count
	}
	return out
}
