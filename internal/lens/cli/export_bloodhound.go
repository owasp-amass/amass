// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export/bloodhound"
	"github.com/owasp-amass/amass/v5/internal/export/targets"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// exportBloodHound writes what root holds, and what was found about it,
// as a graph BloodHound ingests: its names, addresses, networks,
// autonomous systems and services with how they connect, and each
// finding on the asset it is about. A service last seen before since is
// left out; zero keeps every service. It reads only, and holds what it
// writes to the engagement's scope.
func exportBloodHound(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, since time.Time, d delivery) error {
	opt := bloodhound.Options{Include: req.include}
	if err := opt.Check(); err != nil {
		return err
	}
	r, err := lens.FindInventory(lens.WithOrigins(ctx), g, schema, root, req.limits)
	if err != nil {
		return err
	}
	if r.Truncated {
		_, _ = fmt.Fprintf(d.errout, "The graph is partial: the lens stopped early (%s)\n", r.Reason)
	}
	held := targets.Options{Include: strings.Join([]string{targets.Names, targets.Addresses, targets.Networks,
		targets.Services}, ","), Own: req.own, Since: since, Scope: req.scope, Origins: r.Origins}
	list, err := targets.Build(r.Held, held)
	if err != nil {
		return err
	}
	in := bloodhound.Input{Subject: graph.AssetLabel(root), SubjectType: root.Type, At: time.Now(), Held: r.Held,
		List: list, Origins: r.Origins}
	assets, findings := opt.Reads()
	var left []targets.Left
	if assets {
		left = list.Left
	}
	if findings {
		found, named, err := namedFindings(ctx, g, schema, root, req, d.errout)
		if err != nil {
			return err
		}
		var dropped []targets.Left
		in.Findings, in.Named, dropped = inScope(found, named, targets.NewJudge(r.Held, held))
		left = addLeft(left, dropped)
	}
	payload, err := bloodhound.Build(in, opt)
	if err != nil {
		return err
	}
	out := aimed{write: payload.Write, holds: fmt.Sprintf("BloodHound graph for %s: nodes %d, edges %d (names %d, "+
		"addresses %d, networks %d, services %d, findings %d)", in.Subject, len(payload.Nodes), len(payload.Edges),
		payload.Count(bloodhound.KindName), payload.Count(bloodhound.KindAddress),
		payload.Count(bloodhound.KindNetwork), payload.Count(bloodhound.KindService),
		payload.Count(bloodhound.KindFinding))}
	return out.deliver(d, req, left)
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
