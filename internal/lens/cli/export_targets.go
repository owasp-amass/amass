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
	"github.com/owasp-amass/amass/v5/internal/aim"
	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/bloodhound"
	"github.com/owasp-amass/amass/v5/internal/export/wordlist"
	"github.com/owasp-amass/amass/v5/internal/graph"
)

// aimedOps are the exports that aim other tools at a subject: a target
// list, an Nmap XML file, a Burp scope, a ZAP context, a wordlist, an
// ATT&CK Navigator layer and a BloodHound graph, and the findings for a
// pentest report tool (reportOps). Each is written to a file or to
// standard output, and each is held to the engagement's scope file when
// there is one. None is sent anywhere, but that the findings for a
// report tool can be added to that tool's own project. What each holds
// is made by the aim package, which an assistant's tools use too.
var aimedOps = map[string]bool{"export-targets": true, "export-nmap": true, "export-burp": true,
	"export-zap": true, "export-navigator": true, "export-bloodhound": true, "export-sysreptor": true,
	"export-faraday": true, "export-wordlist": true}

// targetFormats are what the exports of targets write them as; an
// export that is none of them writes a list.
var targetFormats = map[string]string{"export-nmap": aim.Nmap, "export-burp": aim.Burp, "export-zap": aim.ZAP}

// targetFormat is what an export of targets writes them as.
func targetFormat(operation string) string {
	if format, ok := targetFormats[operation]; ok {
		return format
	}
	return aim.List
}

// readScope reads the engagement's scope file for an export that aims
// other tools at a subject: the file -scope names, or else the one the
// configuration names (options.export.scope). With neither there is no
// scope, and everything is allowed. A file that cannot be read is
// refused, and so is an engagement that has not started or is over.
func (req *exportRequest) readScope(cfg *config.Config, now time.Time) error {
	if req.scopePath == "" {
		req.scopePath = cfg.ExportScope()
	}
	s, err := aim.ReadScope(req.scopePath, now)
	if s != nil {
		req.scope = s
	}
	return err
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
	case "export-wordlist":
		if req.own {
			return errors.New("a wordlist holds the subject's own words: -held-only is not for it")
		}
		_, err := wordlist.Options{Include: req.include}.Included()
		return err
	case "export-navigator":
		if req.include != "" || req.own {
			return errors.New("an ATT&CK Navigator layer holds techniques: -include and -held-only are not for it")
		}
		return nil
	}
	if reportOps[req.operation] != "" {
		if req.include != "" || req.own {
			return errors.New("the findings for a report tool are every kind of finding: -include and -held-only are " +
				"not for them (-min-severity leaves out the less severe)")
		}
		_, err := export.MostSevere(nil, req.minSeverity)
		return err
	}
	return aim.CheckKinds(targetFormat(req.operation), req.include)
}

// aimRequest is what the request asks an export that aims other tools
// for. A service last seen before since is left out; zero keeps every
// service.
func (req exportRequest) aimRequest(since time.Time) aim.Request {
	command := "amass export nmap -d " + req.domain
	if req.domain == "" {
		command = fmt.Sprintf("amass export nmap -org %q", req.org)
	}
	return aim.Request{Include: req.include, Own: req.own, Since: since, MinSeverity: req.minSeverity,
		Scope: req.scope, Limits: req.limits, Command: command}
}

// exportTargets writes what root holds as what another tool is aimed
// with: a list, a target to a line, of names or of what -include asks
// for; or the same targets as an Nmap XML file, a Burp scope or a ZAP
// context. It reads only. What was written and what was left out, and
// why, go to the error stream, so that the output stays what a tool
// reads.
func exportTargets(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, since time.Time, d delivery) error {
	if req.operation == "export-wordlist" {
		made, err := aim.Wordlist(ctx, g, schema, root, req.aimRequest(since))
		if err != nil {
			return err
		}
		return d.deliverAimed(made, req)
	}
	made, err := aim.Targets(ctx, g, schema, root, targetFormat(req.operation), req.aimRequest(since))
	if err != nil {
		return err
	}
	return d.deliverAimed(made, req)
}

// deliverAimed says what was made and writes it: to the file named,
// which only its owner can read, or else to out.
func (d delivery) deliverAimed(made aim.Made, req exportRequest) error {
	summarizeAimed(d.errout, made, req)
	if d.path == "" {
		return made.Write(d.out)
	}
	return writeOwnerFile(d.path, made.Write)
}

// summarizeAimed says in a few lines what reading stopped early, what
// was made, the scope it was held to, and what was left out.
func summarizeAimed(w io.Writer, made aim.Made, req exportRequest) {
	for _, partial := range made.Partial {
		_, _ = fmt.Fprintln(w, partial)
	}
	_, _ = fmt.Fprintln(w, made.Holds)
	if req.scope != nil {
		name := req.scope.Name
		if name == "" {
			name = req.scopePath
		}
		_, _ = fmt.Fprintf(w, "Held to the scope of %s\n", name)
	}
	if len(made.Left) > 0 {
		_, _ = fmt.Fprintf(w, "Left out: %s\n", strings.Join(made.Left, ", "))
	}
	for _, note := range made.Notes {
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
