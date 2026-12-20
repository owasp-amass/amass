// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"context"
	"fmt"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// gatherDeclared adds what the organization declares of itself: the third
// parties its own subprocessor lists name, its mobile apps, and the
// components its status pages report. The rules read the first; the rest
// are information for the systems the findings are sent to.
func gatherDeclared(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits lens.LensLimits, run func(string, bool, error, []Finding)) {
	if r, err := lens.SearchThirdPartiesWithin(ctx, g, schema, root, limits); err != nil {
		run("vendors", false, err, nil)
	} else {
		var found []Finding
		if f, ok := declaredSubprocessors(r); ok {
			found = append(found, f)
		}
		run("vendors", r.Truncated, nil, found)
	}

	if r, err := lens.FindApps(ctx, g, schema, root, limits); err != nil {
		run("apps", false, err, nil)
	} else {
		var found []Finding
		if len(r.Apps) > 0 {
			f := Finding{Lens: "apps", Kind: kindMobileApp, Count: len(r.Apps),
				Detail: fmt.Sprintf("%d mobile app(s) its sites declare or a store lists it as making", len(r.Apps))}
			for _, a := range r.Apps {
				name := a.ID
				if a.Name != "" {
					name += " (" + a.Name + ")"
				}
				f.Targets = append(f.Targets, Target{Name: name})
			}
			found = append(found, f)
		}
		run("apps", r.Truncated, nil, found)
	}

	if r, err := lens.FindStatusPages(ctx, g, schema, root, limits); err != nil {
		run("web", false, err, nil)
	} else {
		var found []Finding
		for _, p := range r.Pages {
			found = append(found, Finding{Lens: "web", Kind: kindStatusPage,
				Detail:  p.Host + " reports the status of " + strings.Join(p.Components, ", "),
				Targets: []Target{{Type: "FQDN", Name: p.Host}}})
		}
		truncated, _ := r.Partial()
		run("web", truncated, nil, found)
	}
}

// declaredSubprocessors is the finding of the third parties the
// organization's own subprocessor lists name, each reached through the
// first page that names it.
func declaredSubprocessors(r lens.ThirdPartyReport) (Finding, bool) {
	f := Finding{Lens: "vendors", Kind: kindDeclaredSubprocessor}
	declared := lens.DeclaredVendorKind()
	for _, v := range r.Vendors {
		if v.Kind != declared {
			continue
		}
		t := Target{Type: "Organization", Name: v.Vendor, ID: v.VendorID}
		if len(v.Examples) > 0 {
			t.Via = []Target{{Type: "URL", Name: v.Examples[0]}}
		}
		f.Targets = append(f.Targets, t)
	}
	if len(f.Targets) == 0 {
		return f, false
	}
	f.Count = len(f.Targets)
	f.Detail = fmt.Sprintf("%d third part(ies) its own subprocessor lists name", f.Count)
	return f, true
}
