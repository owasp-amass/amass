// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"fmt"
	"testing"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/lens"
)

// A subject with far more names than the drawing holds has some of them
// drawn in every network, however late or small it is, and no address
// without its network, autonomous system and holder.
func TestInfrastructureFit(t *testing.T) {
	var paths []lens.HostingPath
	for i := range 2000 {
		paths = append(paths, lens.HostingPath{Name: fmt.Sprintf("h%d.acme.example", i),
			Address: fmt.Sprintf("198.51.100.%d", i), CIDR: "198.51.100.0/24", ASN: "AS64500", Party: "Acme",
			Holder: "Acme", HolderID: "org"})
	}
	paths = append(paths,
		lens.HostingPath{Name: "late.acme.example", Address: "203.0.113.9", CIDR: "203.0.113.0/24", ASN: "AS64501",
			Party: "Example Cloud", Holder: "Example Cloud", HolderID: "cloud"},
		lens.HostingPath{Name: "shop.acme.example", Aliases: []string{"shops.saas.example"}, Party: "saas.example"})

	fit := InfrastructureFit(paths, 100)
	nodes, edges := InfrastructureGraph(lens.NetworkReport{Root: graph.Asset{ID: "org", Type: "Organization",
		Content: map[string]any{"name": "Acme"}}, Paths: fit})
	// the subject, 25 names and addresses of the large network, one of the
	// small, one name with an alias, and two of each kind of holder
	if len(nodes) != 61 {
		t.Errorf("%d assets are drawn, want a sample of 61", len(nodes))
	}
	if few := InfrastructureFit(paths, 30); len(few) < 8 || len(few) > 13 {
		t.Errorf("%d paths are drawn within 30 assets", len(few))
	}
	layers, held := map[string]int{}, map[int]bool{}
	for _, n := range nodes {
		layers[n.Layer]++
	}
	for _, e := range edges {
		if e.Label == "contains" {
			held[e.To] = true
		}
	}
	if layers[LayerNetwork] != 2 || layers[LayerSystem] != 2 || layers[LayerProvider] != 2 || layers[LayerAlias] != 1 {
		t.Errorf("drawn by layer: %v", layers)
	}
	for _, n := range nodes {
		if n.Layer == LayerAddress && !held[n.ID] {
			t.Errorf("%s is drawn without its network", n.Label)
		}
	}

	if all := InfrastructureFit(paths[1990:], 100); len(all) != 12 {
		t.Errorf("%d of 12 paths that fit are kept", len(all))
	}
	if none := InfrastructureFit(nil, 100); len(none) != 0 {
		t.Errorf("no paths gave %v", none)
	}
}
