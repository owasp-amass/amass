// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/engagement"
	"github.com/owasp-amass/amass/v5/internal/export/navigator"
	"github.com/owasp-amass/amass/v5/internal/export/targets"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// scopedFindings reads the findings of root and holds them to the
// engagement's scope, when there is one: a finding about a host the
// scope does not allow is left out and counted, and one about no host
// (an organization, a count of people) is kept. The scope is judged with
// what the inventory knows of where each name points, so it is read only
// when there is a scope.
func scopedFindings(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, errout io.Writer) ([]export.Finding, []targets.Left, error) {
	findings, partial, err := subjectFindings(ctx, g, schema, root, req.limits)
	if err != nil {
		return nil, nil, err
	}
	if partial != "" {
		_, _ = fmt.Fprintf(errout, "The findings are partial: the %s lens did not finish\n", partial)
	}
	if req.scope == nil {
		return findings, nil, nil
	}
	if req.scope.NamesSystems() {
		ctx = lens.WithOrigins(ctx)
	}
	r, err := lens.FindInventory(ctx, g, schema, root, req.limits)
	if err != nil {
		return nil, nil, err
	}
	judge := targets.NewJudge(r.Held, targets.Options{Scope: req.scope, Origins: r.Origins})
	named := export.Identify(root.Type, graph.AssetLabel(root), findings)
	kept := make([]export.Finding, 0, len(findings))
	out, unlisted := 0, 0
	for i, f := range findings {
		verdict := engagement.In
		if host := export.HostOf(named[i], f); host != "" {
			verdict = judge.Host(host)
		}
		switch verdict {
		case engagement.In:
			kept = append(kept, f)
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
	return kept, left, nil
}

// exportNavigator writes the findings of root as a layer of the ATT&CK
// Navigator: the techniques that what was found opens up, each scored by
// its most severe finding. It reads only.
func exportNavigator(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	req exportRequest, d delivery) error {
	findings, left, err := scopedFindings(ctx, g, schema, root, req, d.errout)
	if err != nil {
		return err
	}
	opt := navigator.Options{Subject: graph.AssetLabel(root), SubjectType: root.Type, At: time.Now()}
	if req.scope != nil {
		opt.Scope = req.scope.Name
	}
	layer := navigator.Build(findings, opt)
	out := aimed{write: layer.Write, holds: fmt.Sprintf("ATT&CK Navigator layer for %s: techniques %d, from %d findings",
		opt.Subject, layer.Techniques(), len(findings))}
	return out.deliver(d, req, left)
}
