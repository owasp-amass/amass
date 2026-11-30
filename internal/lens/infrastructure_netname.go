// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"time"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// netNameNetworks scores the netblocks named for the organization
// (ipnet-name-own-domain, semantics network_names.json): a netblock holding
// an address one of the organization's own names resolves to, whose
// registration's net name carries the label of the name's registered domain
// as a word (EXISP-UTICA-01 for utica.edu), and the netblocks a registry search
// found named like that one (the same net_name_search pattern). An ISP names
// its reassignments to a customer after it even when it hides the customer as
// Private Customer. The address ties the name to the organization, so a name
// alone never counts.
func netNameNetworks(ctx context.Context, g graph.Graph, apexIDs []string,
	add func(string, string, string, string, ...graph.WitnessEdge)) {
	names := semantics.NetworkNamesCatalog()
	seen := map[string]bool{}
	for _, apexID := range apexIDs {
		apex, err := g.GetAsset(ctx, apexID)
		if err != nil {
			continue
		}
		label := names.Label(graph.RegisteredDomain(graph.FQDNName(apex)))
		if label == "" {
			continue
		}
		for _, hostID := range apexHosts(ctx, g, apexID) {
			for _, n := range namedNetworks(ctx, g, hostID, label, names) {
				if seen[n.recID] {
					continue
				}
				seen[n.recID] = true
				add("Netblock", n.cidr, SigIPNetNameOwnDomain,
					"named for "+label+" and holding an address of its names", n.witness...)
				namedAlike(ctx, g, n, label, add)
			}
		}
	}
}

// namedNet is a netblock named for the organization: its CIDR, its
// registration record and net name, and the witness chain host --dns_record-->
// address, netblock --contains--> address, netblock --registration--> record.
type namedNet struct {
	cidr, recID, netName string
	witness              []graph.WitnessEdge
}

// namedNetworks returns the netblocks holding an address the host resolves to
// whose registration's net name carries label.
func namedNetworks(ctx context.Context, g graph.Graph, hostID, label string,
	names semantics.NetworkNames) []namedNet {
	records, err := g.Edges(ctx, hostID, "out", "dns_record", time.Time{})
	if err != nil {
		return nil
	}
	var out []namedNet
	for _, re := range records {
		addr, err := g.GetAsset(ctx, re.ToID)
		if err != nil || addr.Type != "IPAddress" {
			continue
		}
		addrW := graph.WitnessEdge{EdgeID: re.ID, Label: re.Label, RelationType: re.Type, FromID: hostID,
			FromType: "FQDN", ToID: addr.ID, ToType: "IPAddress", To: graph.AssetLabel(addr)}
		nets, err := g.Edges(ctx, addr.ID, "in", "contains", time.Time{})
		if err != nil {
			continue
		}
		for _, ne := range nets {
			nb, err := g.GetAsset(ctx, ne.FromID)
			if err != nil || nb.Type != "Netblock" {
				continue
			}
			regs, err := g.Edges(ctx, nb.ID, "out", "registration", time.Time{})
			if err != nil {
				continue
			}
			for _, rg := range regs {
				rec, err := g.GetAsset(ctx, rg.ToID)
				name := graph.ContentString(rec, "name")
				if err != nil || !names.Carries(name, label) {
					continue
				}
				out = append(out, namedNet{cidr: graph.ContentString(nb, "cidr"), recID: rec.ID, netName: name,
					witness: []graph.WitnessEdge{addrW,
						{EdgeID: ne.ID, Label: ne.Label, RelationType: ne.Type, FromID: nb.ID, FromType: "Netblock",
							ToID: addr.ID, ToType: "IPAddress"},
						{EdgeID: rg.ID, Label: rg.Label, RelationType: rg.Type, FromID: nb.ID, FromType: "Netblock",
							ToID: rec.ID, ToType: "IPNetRecord", To: name}}})
			}
		}
	}
	return out
}

// namedAlike adds the netblocks whose records a registry search found named
// like the record of n (the same net_name_search pattern) and that carry the
// label too, witnessed by the chain that tied n to the organization. A
// repository without value searches gives none.
func namedAlike(ctx context.Context, g graph.Graph, n namedNet, label string,
	add func(string, string, string, string, ...graph.WitnessEdge)) {
	vs, ok := g.(ValueSearcher)
	if !ok {
		return
	}
	ev, err := g.Evidence(ctx, n.recID, 50)
	if err != nil {
		return
	}
	names := semantics.NetworkNamesCatalog()
	for _, pattern := range propertyValues(ev, semantics.NetNameSearchProperty) {
		found, _, err := vs.FindByTagValue(ctx, "IPNetRecord", semantics.NetNameSearchProperty, pattern, false, 0)
		if err != nil {
			return
		}
		for _, rec := range found {
			if rec.ID == n.recID || !names.Carries(graph.ContentString(rec, "name"), label) {
				continue
			}
			regs, err := g.Edges(ctx, rec.ID, "in", "registration", time.Time{})
			if err != nil {
				continue
			}
			for _, rg := range regs {
				nb, err := g.GetAsset(ctx, rg.FromID)
				if err != nil || nb.Type != "Netblock" {
					continue
				}
				w := graph.WitnessEdge{EdgeID: rg.ID, Label: rg.Label, RelationType: rg.Type, FromID: nb.ID,
					FromType: "Netblock", ToID: rec.ID, ToType: "IPNetRecord", To: graph.ContentString(rec, "name")}
				add("Netblock", graph.ContentString(nb, "cidr"), SigIPNetNameOwnDomain,
					"named like "+n.netName+", a network of "+label+"'s names ("+pattern+")",
					append(append([]graph.WitnessEdge{}, n.witness...), w)...)
			}
		}
	}
}
