// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/config"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/export/targets"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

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

// exportTargets writes what root holds as a list other tools are aimed
// with, a target to a line: names, or what -include asks for. A service
// last seen before since is left out; zero keeps every service. It reads
// only. What the list holds and what it left out, and why, go to the
// error stream, so that the list stays what a tool reads.
func exportTargets(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, since time.Time, d delivery) error {
	opt := targets.Options{Include: req.include, Own: req.own, Since: since, Scope: req.scope}
	if req.scope.NamesSystems() {
		ctx = lens.WithOrigins(ctx)
	}
	r, err := lens.FindInventory(ctx, g, schema, root, req.limits)
	if err != nil {
		return err
	}
	if r.Truncated {
		_, _ = fmt.Fprintf(d.errout, "The list is partial: the lens stopped early (%s)\n", r.Reason)
	}
	opt.Origins = r.Origins
	list, err := targets.Build(r.Held, opt)
	if err != nil {
		return err
	}
	writeTargetSummary(d.errout, graph.AssetLabel(root), req, list)
	if d.path == "" {
		return list.Write(d.out)
	}
	return writeOwnerFile(d.path, list.Write)
}

// writeTargetSummary says in a few lines what a list holds, the scope it
// was held to, and what it left out.
func writeTargetSummary(w io.Writer, subject string, req exportRequest, list targets.List) {
	held := make([]string, len(list.Kinds))
	for i, kind := range list.Kinds {
		held[i] = fmt.Sprintf("%s %d", kind, list.Count[kind])
	}
	_, _ = fmt.Fprintf(w, "Targets for %s: %s\n", subject, strings.Join(held, ", "))
	if req.scope != nil {
		name := req.scope.Name
		if name == "" {
			name = req.scopePath
		}
		_, _ = fmt.Fprintf(w, "Held to the scope of %s\n", name)
	}
	if len(list.Left) == 0 {
		return
	}
	left := make([]string, len(list.Left))
	for i, l := range list.Left {
		left[i] = fmt.Sprintf("%d %s", l.Count, l.Reason)
	}
	_, _ = fmt.Fprintf(w, "Left out: %s\n", strings.Join(left, ", "))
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
