// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package attack

import (
	"context"
	"strconv"
	"strings"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
)

// resolveTargets finds the stored asset each step's target names, for a
// reader that draws the steps: a name, an address or a URL.
// storedFindings are the vulnerabilities stored in the database, one finding
// for each asset they are stored on: the service, or the product it runs,
// reached through its host and the service.
func storedFindings(stored []lens.StoredVulnerability) []Finding {
	var order []string
	byAsset := map[string]*Finding{}
	for _, v := range stored {
		f, ok := byAsset[v.AssetID]
		if !ok {
			f = &Finding{Lens: "vulns", Kind: kindCVE, Targets: []Target{storedTarget(v)}}
			byAsset[v.AssetID] = f
			order = append(order, v.AssetID)
		}
		if v.KEV {
			f.Kind = kindKnownExploited
		}
		where := v.Endpoint
		if where == "" {
			where = v.Asset
		}
		f.Vulns = append(f.Vulns, Vuln{ID: v.ID, Score: v.Score, Severity: v.Severity, KEV: v.KEV, Where: where,
			Stored: true, StoredBy: v.DataSource, Description: v.Description, Reference: v.Reference})
	}
	out := make([]Finding, 0, len(order))
	for _, id := range order {
		f := byAsset[id]
		var ids []string
		for _, v := range f.Vulns[:min(5, len(f.Vulns))] {
			ids = append(ids, v.ID)
		}
		f.Detail = "stored on " + f.Targets[0].Where() + ": " + strings.Join(ids, ", ")
		out = append(out, *f)
	}
	return out
}

// storedTarget is the asset a stored vulnerability is on: a service,
// reached through its host, or the product a service runs, reached through
// the host and the service.
func storedTarget(v lens.StoredVulnerability) Target {
	var via []Target
	if v.Endpoint != "" {
		via = append(via, Target{Name: endpointHost(v.Endpoint)})
	}
	if v.AssetID == v.ServiceID {
		name := v.Endpoint
		if name == "" {
			name = v.Asset
		}
		return Target{Type: "Service", Name: name, ID: v.AssetID, Via: via}
	}
	if v.ServiceID != "" {
		via = append(via, Target{Type: "Service", Name: v.Endpoint, ID: v.ServiceID})
	}
	return Target{Type: v.AssetType, Name: v.Asset + " · stored vulnerabilities", ID: v.AssetID, Via: via}
}

// softwareTarget is vulnerable software on one stored service: the Product
// stored for the service when one names it, else the software as identified,
// reached through the service's host and the service.
func softwareTarget(s lens.VulnerableSoftware, sv lens.VulnerableService) Target {
	kev := 0
	for _, m := range s.CVEs {
		if m.KEV {
			kev++
		}
	}
	name := strings.TrimSpace(s.Product+" "+s.Version) + " · " + plural(len(s.CVEs), "CVE", "CVEs")
	if kev > 0 {
		name += ", " + strconv.Itoa(kev) + " known exploited"
	}
	return Target{Type: "Product", Name: name, ID: sv.ProductID,
		Via: []Target{{Name: endpointHost(sv.Endpoint)}, {Type: "Service", Name: sv.Endpoint, ID: sv.ServiceID}}}
}

func resolveTargets(ctx context.Context, g graph.Graph, steps []Step) {
	names := namer{ctx: ctx, g: g}
	for i := range steps {
		for k := range steps[i].Targets {
			names.resolve(&steps[i].Targets[k])
		}
	}
}

// ResolveFindings finds the stored asset each finding's targets name, for a
// reader that leads from a finding to its evidence. Plan does so for the
// steps alone, which name fewer.
func (r Report) ResolveFindings(ctx context.Context, g graph.Graph) {
	names := namer{ctx: ctx, g: graph.Cached(g), found: map[string]graph.Asset{}}
	for i := range r.Findings {
		for k := range r.Findings[i].Targets {
			names.resolve(&r.Findings[i].Targets[k])
		}
	}
}

// namer resolves targets; found keeps each name looked up, when it is set.
type namer struct {
	ctx   context.Context
	g     graph.Graph
	found map[string]graph.Asset
}

func (n namer) resolve(t *Target) {
	for k := range t.Via {
		n.resolve(&t.Via[k])
	}
	// a product is named for the reader, not by a stored field
	if t.ID != "" || t.Type == "Product" {
		return
	}
	a, known := n.found[t.Name]
	if !known {
		a, _ = Named(n.ctx, n.g, t.Name)
		if n.found != nil {
			n.found[t.Name] = a
		}
	}
	if a.ID != "" {
		t.ID, t.Type = a.ID, a.Type
	}
}
