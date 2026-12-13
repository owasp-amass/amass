// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/aim"
	"github.com/owasp-amass/amass/v5/internal/export/faraday"
	"github.com/owasp-amass/amass/v5/internal/export/sysreptor"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/asset-db/repository"
)

// reportOps are the exports that write a subject's findings for a
// pentest report tool, and the name -to gives that tool. Each is also
// one of aimedOps: held to the engagement's scope, and written to a file
// or to standard output unless -to names its own tool.
var reportOps = map[string]string{"export-sysreptor": sysreptor.Name, "export-faraday": faraday.Name}

// reportNames lists the report tools findings are written for.
func reportNames() []string {
	names := make([]string, 0, len(reportOps))
	for _, name := range reportOps {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// knownReport reports whether name names a report tool.
func knownReport(name string) bool {
	for _, tool := range reportOps {
		if tool == name {
			return true
		}
	}
	return false
}

// reportProject is a project of a report tool (sysreptor.Client). Held
// only reads; Create is the only change made, and nothing the project
// holds is edited, moved or deleted.
type reportProject interface {
	Label() string
	Held(ctx context.Context) (map[string]sysreptor.Held, error)
	Create(ctx context.Context, f sysreptor.Finding) (string, error)
}

// newReportProject makes the project of the report tool named, from
// where the configuration says it is (options.export.<name>) and its API
// token: in the export credential set of the database's encrypted store,
// or else in the environment. The token is not read from a flag.
func newReportProject(name string, cfg *config.Config, repo repository.Repository, lookup func(string) (string, bool),
	environ []string) (reportProject, error) {
	settings := cfg.ExportSettings(name)
	if err := checkSettings(name, settings, sysreptor.Settings()); err != nil {
		return nil, err
	}
	secret, err := exportSecrets(repo, lookup, environ)
	if err != nil {
		return nil, err
	}
	token, err := secret(sysreptor.CredentialSource, "apikey")
	if err != nil {
		return nil, err
	}
	return sysreptor.New(settings, token)
}

// exportSysReptor writes the findings of root as SysReptor takes them,
// one for each kind of finding and each known vulnerability: as the file
// its command line reads, or into the project the request carries. It
// reads the database only; what it does to a project is addFindings'.
func exportSysReptor(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	made, findings, err := aim.SysReptorFindings(ctx, g, schema, root, req.aimRequest(time.Time{}))
	if err != nil {
		return err
	}
	if req.project == nil {
		return d.deliverAimed(made, req)
	}
	summarizeAimed(d.errout, made, req)
	return addFindings(ctx, req.project, findings, req.apply, d)
}

// addFindings adds to a project the findings it does not hold, or with
// no apply says which it would add. A finding is told from every other
// by its key, which is in its description: one the project holds is left
// as it is, whatever a tester made of it, and when what it lists as
// affected is no longer what Amass reports, that is said and nothing is
// changed.
func addFindings(ctx context.Context, to reportProject, findings []sysreptor.Finding, apply bool, d delivery) error {
	held, err := to.Held(ctx)
	if err != nil {
		return err
	}
	added, there, differ := 0, 0, 0
	for _, f := range findings {
		h, ok := held[f.Key]
		switch {
		case ok:
			there++
			if !sameComponents(h.Components, f.Data.AffectedComponents) {
				differ++
				title := h.Title
				if title == "" {
					title = f.Data.Title
				}
				_, _ = fmt.Fprintf(d.out, "In the project, and what Amass reports as affected has changed: %s\n", title)
			}
		case apply:
			if _, err := to.Create(ctx, f); err != nil {
				return fmt.Errorf("%w (%d findings were added before it)", err, added)
			}
			added++
			_, _ = fmt.Fprintf(d.out, "Added: %s (%s)\n", f.Data.Title, f.Data.Severity)
		default:
			added++
			_, _ = fmt.Fprintf(d.out, "Would add: %s (%s)\n", f.Data.Title, f.Data.Severity)
		}
	}
	did := "to add"
	if apply {
		did = "added"
	}
	_, _ = fmt.Fprintf(d.out, "%s: %d %s, %d already there and left as they are\n", to.Label(), added, did, there)
	if differ > 0 {
		_, _ = fmt.Fprintf(d.out, "%d of those there list other affected components than Amass reports now: they "+
			"were not changed\n", differ)
	}
	if !apply {
		_, err = fmt.Fprintln(d.out, "Nothing was changed: add -apply to add the findings")
	}
	return err
}

// sameComponents reports whether two lists of affected components hold
// the same entries, in any order.
func sameComponents(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string{}, a...), append([]string{}, b...)
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, "\x00") == strings.Join(y, "\x00")
}
