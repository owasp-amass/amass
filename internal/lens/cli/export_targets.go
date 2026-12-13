// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/afmt"
	"github.com/owasp-amass/amass/v5/internal/export/bloodhound"
	"github.com/owasp-amass/amass/v5/internal/export/burp"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/export/nmap"
	"github.com/owasp-amass/amass/v5/internal/export/targets"
	"github.com/owasp-amass/amass/v5/internal/export/zap"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// aimedOps are the exports that aim other tools at a subject: a target
// list, an Nmap XML file, a Burp scope, a ZAP context, an ATT&CK
// Navigator layer and a BloodHound graph. Each is written to a file or
// to standard output and sent nowhere, and each is held to the
// engagement's scope file when there is one.
var aimedOps = map[string]bool{"export-targets": true, "export-nmap": true, "export-burp": true,
	"export-zap": true, "export-navigator": true, "export-bloodhound": true}

// readScope reads the engagement's scope file for an export that aims
// other tools at a subject: the file -scope names, or else the one the
// configuration names (options.export.scope). With neither there is no
// scope, and everything is allowed. A file that cannot be read is
// refused, and so is an engagement that has not started or is over.
func (req *exportRequest) readScope(cfg *config.Config, now time.Time) error {
	if req.scopePath == "" {
		req.scopePath = cfg.ExportScope()
	}
	if req.scopePath == "" {
		return nil
	}
	s, err := engagement.Read(req.scopePath)
	if err != nil {
		return err
	}
	req.scope = s
	return s.Open(now)
}

// checkKinds refuses what -include asks for that the export does not
// hold: a target list holds every kind of target, a Burp scope and a ZAP
// context names and addresses, a BloodHound graph the assets, the
// findings or both, an Nmap file services and nothing else, and a
// Navigator layer techniques.
func (req exportRequest) checkKinds() error {
	switch req.operation {
	case "export-bloodhound":
		return bloodhound.Options{Include: req.include}.Check()
	case "export-nmap":
		if req.include != "" {
			return errors.New("an Nmap file holds services: -include is not for it")
		}
		return nil
	case "export-navigator":
		if req.include != "" || req.own {
			return errors.New("an ATT&CK Navigator layer holds techniques: -include and -own are not for it")
		}
		return nil
	}
	kinds, err := targets.Options{Include: req.include}.Included()
	if err != nil || req.operation == "export-targets" {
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

// aimed is what an export that aims other tools writes: how it is
// written, what it holds in a line, and what it says beyond what the
// list left out.
type aimed struct {
	write func(io.Writer) error
	holds string
	// left are more targets left out, each as "3 of a reason", and notes
	// whole lines
	left, notes []string
}

// exportTargets writes what root holds as what another tool is aimed
// with: a list, a target to a line, of names or of what -include asks
// for; or the same targets as an Nmap XML file, a Burp scope or a ZAP
// context. A service last seen before since is left out; zero keeps
// every service. It reads only. What was written and what was left out,
// and why, go to the error stream, so that the output stays what a tool
// reads.
func exportTargets(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, since time.Time, d delivery) error {
	opt := targets.Options{Include: req.include, Own: req.own, Since: since, Scope: req.scope}
	if req.operation == "export-nmap" {
		opt.Include = targets.Services
	}
	if req.scope.NamesSystems() {
		ctx = lens.WithOrigins(ctx)
	}
	r, err := lens.FindInventory(ctx, g, schema, root, req.limits)
	if err != nil {
		return err
	}
	if r.Truncated {
		_, _ = fmt.Fprintf(d.errout, "What was written is partial: the lens stopped early (%s)\n", r.Reason)
	}
	opt.Origins = r.Origins
	list, err := targets.Build(r.Held, opt)
	if err != nil {
		return err
	}

	subject := graph.AssetLabel(root)
	held := make([]string, len(list.Kinds))
	for i, kind := range list.Kinds {
		held[i] = fmt.Sprintf("%s %d", kind, list.Count[kind])
	}
	out := aimed{write: list.Write, holds: fmt.Sprintf("Targets for %s: %s", subject, strings.Join(held, ", "))}
	switch req.operation {
	case "export-nmap":
		if out, err = nmapFile(ctx, g, schema, root, req, list, d.errout); err != nil {
			return err
		}
	case "export-burp":
		s := burp.Build(list.Lines, req.scope.Excluded())
		out = aimed{write: s.Write, holds: fmt.Sprintf("Burp scope for %s: include rules %d, exclude rules %d", subject,
			len(s.Include), len(s.Exclude)), notes: unwritten(s.Unwritten, "Burp has no rule for")}
	case "export-zap":
		c := zap.Build("OWASP Amass: "+subject, "Written by amass export zap", list.Lines, req.scope.Excluded())
		out = aimed{write: c.Write, holds: fmt.Sprintf("ZAP context for %s: include expressions %d, exclude "+
			"expressions %d", subject, len(c.Includes()), len(c.Excludes())),
			notes: unwritten(c.Unwritten, "no expression says")}
	}
	return out.deliver(d, req, list.Left)
}

// nmapFile makes the Nmap XML file of the list's services, each with
// what the services lens knows of it: its kind, the software identified
// and whether it presented a certificate.
func nmapFile(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset, req exportRequest,
	list targets.List, errout io.Writer) (aimed, error) {
	r, err := lens.FindServices(ctx, g, schema, root, req.limits)
	if err != nil {
		return aimed{}, err
	}
	if r.Truncated {
		_, _ = fmt.Fprintf(errout, "What is known of the services is partial: the lens stopped early (%s)\n", r.Reason)
	}
	details := make(map[string]nmap.Detail, len(r.Services))
	for _, s := range r.Services {
		detail := nmap.Detail{Type: s.ServiceType, TLS: len(s.Certificates) > 0}
		if len(s.Identified) > 0 {
			detail.Product, detail.Version = s.Identified[0].Product, s.Identified[0].Version
		}
		details[s.Service.ID] = detail
	}
	args := "amass export nmap -d " + req.domain
	if req.domain == "" {
		args = fmt.Sprintf("amass export nmap -org %q", req.org)
	}
	run := nmap.Build(nmap.Input{Args: args, Version: afmt.Version, At: time.Now(), Endpoints: list.Endpoints,
		Details: details})
	out := aimed{write: run.Write, holds: fmt.Sprintf("Nmap XML for %s: hosts %d, ports %d", graph.AssetLabel(root),
		run.Hosts, run.Ports)}
	if run.Unplaced > 0 {
		out.left = []string{fmt.Sprintf("%d with no address to list them under", run.Unplaced)}
	}
	return out, nil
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

// deliver says what was written and writes it: to the file named, which
// only its owner can read, or else to out.
func (a aimed) deliver(d delivery, req exportRequest, left []targets.Left) error {
	a.summarize(d.errout, req, left)
	if d.path == "" {
		return a.write(d.out)
	}
	return writeOwnerFile(d.path, a.write)
}

// summarize says in a few lines what was written, the scope it was held
// to, and what was left out.
func (a aimed) summarize(w io.Writer, req exportRequest, left []targets.Left) {
	_, _ = fmt.Fprintln(w, a.holds)
	if req.scope != nil {
		name := req.scope.Name
		if name == "" {
			name = req.scopePath
		}
		_, _ = fmt.Fprintf(w, "Held to the scope of %s\n", name)
	}
	out := make([]string, 0, len(left)+len(a.left))
	for _, l := range left {
		out = append(out, fmt.Sprintf("%d %s", l.Count, l.Reason))
	}
	if out = append(out, a.left...); len(out) > 0 {
		_, _ = fmt.Fprintf(w, "Left out: %s\n", strings.Join(out, ", "))
	}
	for _, note := range a.notes {
		_, _ = fmt.Fprintln(w, note)
	}
}

// writeOwnerFile writes a file only its owner can read: what an export
// writes says where an organization can be reached.
func writeOwnerFile(path string, write func(io.Writer) error) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := write(file); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
