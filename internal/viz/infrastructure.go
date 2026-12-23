// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"fmt"
	"sort"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// The layers of the infrastructure view, from the subject down to the
// parties hosting it.
const (
	LayerDomain   = "domain"
	LayerName     = "name"
	LayerAlias    = "alias"
	LayerAddress  = "address"
	LayerNetwork  = "network"
	LayerSystem   = "autonomous_system"
	LayerProvider = "provider"
)

// InfrastructureLayers lists the infrastructure view's layers in order.
var InfrastructureLayers = []string{LayerDomain, LayerName, LayerAlias, LayerAddress, LayerNetwork, LayerSystem,
	LayerProvider}

// infraBuilder adds each node and edge of the infrastructure view once.
type infraBuilder struct {
	nodes []Node
	edges []Edge
	ids   map[string]int
	seen  map[[2]int]bool
}

func (b *infraBuilder) node(layer, typ, label, group, title string) int {
	key := layer + "\x00" + label
	if i, ok := b.ids[key]; ok {
		return i
	}
	i := len(b.nodes)
	b.ids[key] = i
	b.nodes = append(b.nodes, Node{ID: i, Type: typ, Label: label, Title: title, Layer: layer, Group: group})
	return i
}

// holder adds a stored organization holding networks, once by its ID.
func (b *infraBuilder) holder(id, label, group string) int {
	key := LayerProvider + "\x00" + id
	if i, ok := b.ids[key]; ok {
		return i
	}
	i := len(b.nodes)
	b.ids[key] = i
	b.nodes = append(b.nodes, Node{ID: i, Type: "Organization", Label: label, Title: "held by: " + label,
		Layer: LayerProvider, Group: group, AssetID: id})
	return i
}

// edge adds a stored relation, labeled and directed as the Open Asset Model
// stores it; title says more about it when the label alone does not (the
// record type of a dns_record).
func (b *infraBuilder) edge(from, to int, label, title string) {
	b.add(Edge{From: from, To: to, Label: label, Title: title})
}

// derived adds an edge that stands for the stored relations hops names, and
// is drawn as the view's own, never as one stored relation.
func (b *infraBuilder) derived(from, to int, label, hops string) {
	b.add(Edge{From: from, To: to, Label: label, Title: hops, Derived: true})
}

func (b *infraBuilder) add(e Edge) {
	if e.From == e.To || b.seen[[2]int{e.From, e.To}] {
		return
	}
	b.seen[[2]int{e.From, e.To}] = true
	if e.Title == "" {
		e.Title = e.Label
	}
	b.edges = append(b.edges, e)
}

// The stored relations an infrastructure edge of the view's own stands for.
const (
	// heldByHops is a network's registration, read to the organization
	// holding it.
	heldByHops = "Netblock --registration--> IPNetRecord --registrant_contact--> ContactRecord " +
		"--organization--> Organization"
	// heldAddressHops is the same for an address no stored network holds.
	heldAddressHops = "the network holding the address --registration--> IPNetRecord --registrant_contact--> " +
		"ContactRecord --organization--> Organization"
	// announcesAddressHops is an autonomous system announcing the network an
	// address is in, when that network is not stored.
	announcesAddressHops = "AutonomousSystem --announces--> the network holding the address"
	// ownsNameHops ties an organization to a name of one of its domains.
	ownsNameHops = "the organization's domains (their registration's registrant, or its website), " +
		"--node--> the name"
)

// InfrastructureGraph draws where a domain's or organization's names are
// hosted, from the network lens: the subject on top; its names; the aliases
// they follow; the addresses they resolve to; the networks holding those,
// the autonomous systems announcing them and the stored organizations
// holding the networks (the subject's own for its own space). Each step that
// is one stored relation is drawn as the Open Asset Model stores it: a name
// --dns_record--> its alias or address, a network --contains--> an address,
// an autonomous system --announces--> a network, a domain --node--> a name.
// The step from a network to the organization holding it, and from an
// organization to its names, each stand for several stored relations: they
// are Derived edges, named held_by and owns. A party no
// stored organization stands for (one known only by a registration's name
// or a domain, addresses with no recorded owner, reserved addresses) is
// drawn as no organization: the path ends where the data does. Every node
// below the subject carries the party hosting it as its group, so a drawing
// can color the hosting by provider. Crawled URLs and the other assets of a
// footprint are left out.
func InfrastructureGraph(r lens.NetworkReport) ([]Node, []Edge) {
	b := &infraBuilder{ids: map[string]int{}, seen: map[[2]int]bool{}}
	rootLabel := graph.AssetLabel(r.Root)
	if r.Root.Type == "FQDN" {
		rootLabel = graph.FQDNName(r.Root)
	}
	root := b.node(LayerDomain, r.Root.Type, rootLabel, "", r.Root.Type+": "+rootLabel)

	for _, p := range r.Paths {
		party := p.Party
		if p.Own {
			party = "own"
		}
		cur := root
		if !strings.EqualFold(p.Name, rootLabel) {
			cur = b.node(LayerName, "FQDN", p.Name, party, "name: "+p.Name+" — "+party)
			if r.Root.Type == "FQDN" {
				b.edge(root, cur, "node", "")
			} else {
				b.derived(root, cur, "owns", ownsNameHops)
			}
		}
		for _, a := range p.Aliases {
			next := b.node(LayerAlias, "FQDN", a, party, "alias: "+a+" — "+party)
			b.edge(cur, next, "dns_record", "dns_record (CNAME)")
			cur = next
		}

		// the last asset of the path, which the holding organization holds
		held := -1
		if p.Address != "" {
			title := "address: " + p.Address + " — " + party
			if p.Region != "" || p.Service != "" {
				title += " (" + strings.TrimSpace(p.Region+" "+p.Service) + ")"
			}
			addr := b.node(LayerAddress, "IPAddress", p.Address, party, title)
			b.edge(cur, addr, "dns_record", "dns_record (A or AAAA)")
			held = addr
		}
		if p.CIDR != "" && held >= 0 {
			net := b.node(LayerNetwork, "Netblock", p.CIDR, party, "network: "+p.CIDR+" — "+party)
			b.edge(net, held, "contains", "")
			held = net
		}
		if p.ASN != "" && held >= 0 {
			as := b.node(LayerSystem, "AutonomousSystem", p.ASN, party, "autonomous system: "+p.ASN+" — "+party)
			if p.CIDR != "" {
				b.edge(as, held, "announces", "")
			} else {
				// no network is stored between them
				b.derived(as, held, "announces", announcesAddressHops)
			}
		}
		if p.HolderID != "" && held >= 0 {
			hops := heldByHops
			if p.CIDR == "" {
				hops = heldAddressHops
			}
			b.derived(held, b.holder(p.HolderID, p.Holder, party), "held_by", hops)
		}
	}

	return b.nodes, b.edges
}

// MermaidInfrastructure summarizes the infrastructure view for a client
// that draws Mermaid: the subject and the stored organizations hosting its
// names (its own for its own space), each with how many names and
// networks. A party no stored organization stands for gets no box.
func MermaidInfrastructure(r lens.NetworkReport) string {
	label := graph.AssetLabel(r.Root)
	if r.Root.Type == "FQDN" {
		label = graph.FQDNName(r.Root)
	}

	hosting := append([]lens.HostingShare(nil), r.Hosting...)
	sort.SliceStable(hosting, func(i, j int) bool { return hosting[i].Names > hosting[j].Names })
	// the stored organization each party is, from the paths that name it
	holders := map[string]string{}
	for _, p := range r.Paths {
		if p.HolderID != "" {
			holders[p.Party] = p.Holder
		}
	}

	var b strings.Builder
	b.WriteString("flowchart LR\n")
	fmt.Fprintf(&b, "  root[\"%s\"]\n", safe(label))
	i := 0
	for _, h := range hosting {
		holder, ok := holders[h.Party]
		if !ok {
			continue
		}
		box := safe(holder)
		if n := len(h.Networks); n > 0 {
			box += fmt.Sprintf(" (%d network(s))", n)
		}
		fmt.Fprintf(&b, "  p%d[\"%s\"]\n", i, box)
		fmt.Fprintf(&b, "  root -->|\"%d name(s)\"| p%d\n", h.Names, i)
		i++
	}
	return b.String()
}
