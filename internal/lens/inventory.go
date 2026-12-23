// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/semantics"
)

// InventoryReport is what a domain or an organization holds, as an asset
// inventory lists assets: by kind and by what names each.
type InventoryReport struct {
	Root graph.Asset
	// Held is the subject's assets, its domains and networks and the
	// organizations they are attributed to, as inventory.Reconcile
	// compares them with an inventory.
	Held inventory.Held
	// Origins says which autonomous system announces an address or a
	// network: its number, by the address or the range as written and as
	// matched. It is filled only when the context asks (WithOrigins).
	Origins   map[string]string
	Reads     int
	Truncated bool
	Reason    string
}

// accountIDTypes are the words in an identifier's type that say it names
// an account or a tenant with a provider, not a person or a company.
var accountIDTypes = []string{"account", "tenant", "subscription", "project", "okta_org"}

// FindInventory walks the controlled footprint of a domain or organization,
// as the changes lens does, and gives each asset an inventory could list
// as an item of its kind: names with the addresses they point at, the
// services on the subject's hosts with their certificates and software,
// addresses, networks, autonomous systems, registered domains, web
// addresses, storage buckets, accounts and organizations. People, phone
// numbers and street addresses are left out. An address a name points at
// that the subject does not hold is kept to be matched (Item.Derived). It
// reads only.
func FindInventory(ctx context.Context, g graph.Graph, schema graph.SchemaCatalog, root graph.Asset,
	limits LensLimits) (InventoryReport, error) {
	out := InventoryReport{Root: root}
	meaning := graph.MeaningsOf(schema)
	if schema == nil || meaning == nil {
		return out, errors.New("the inventory requires relationship semantics")
	}
	bounded, ok := g.(graph.BoundedGraph)
	if !ok {
		return out, errors.New("bounded graph reader required")
	}
	if err := limits.Validate(); err != nil {
		return out, err
	}

	report := ThirdPartyReport{Root: root, FootprintTypes: map[string]int{}}
	w := newLensWalker(ctx, g, bounded, meaning, schema.Relations(), root, &report)
	w.limit(limits)
	roots := []graph.Asset{root}
	owners, err := w.footprintOwners(root)
	if err != nil {
		return out, err
	}
	roots = append(roots, owners...)
	owned, order, err := w.controlledFootprint(roots)
	if err != nil {
		return out, err
	}

	c := inventoryCollector{held: &out.Held, seen: map[string]int{}}
	for _, r := range roots {
		if r.Type == "Organization" {
			c.owner(r)
		}
		if r.Type == "FQDN" {
			c.domain(graph.RegisteredDomain(graph.FQDNName(r)))
		}
	}
	for _, id := range order {
		c.asset(owned[id], false)
	}

	// what the subject's hosts point at and listen on is read from each
	// host's own relations, and a service's certificate and software from
	// the service's
	for _, id := range order {
		host := owned[id]
		if host.Type != "FQDN" && host.Type != "IPAddress" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if w.outOfReads() {
			w.truncate("database read limit")
			break
		}
		edges, err := w.neighbors(host.ID)
		if err != nil {
			return out, err
		}
		if err := w.prefetch(host, edges); err != nil {
			return out, err
		}
		for _, e := range edges {
			if e.FromID != host.ID || (e.Label != "dns_record" && e.Label != "port") {
				continue
			}
			other, err := w.asset(e.ToID)
			if err != nil {
				return out, err
			}
			switch {
			case e.Label == "dns_record" && host.Type == "FQDN" && other.Type == "IPAddress":
				_, held := owned[other.ID]
				c.pointsAt(host, other, !held)
			case e.Label == "port" && other.Type == "Service":
				if !c.service(host, other, e) {
					continue
				}
				// what the service's stored headers or banner name runs
				// there too, with its version
				for _, p := range identifyProducts(other) {
					c.identified(other, p)
				}
				behind, err := w.neighbors(other.ID)
				if err != nil {
					return out, err
				}
				if err := w.prefetch(other, behind); err != nil {
					return out, err
				}
				for _, b := range behind {
					if b.FromID != other.ID || (b.Label != "certificate" && b.Label != "product_used") {
						continue
					}
					if a, err := w.asset(b.ToID); err == nil {
						c.asset(a, false)
					}
				}
			}
		}
	}

	if err := c.apps(w, owned, order); err != nil {
		return out, err
	}

	if ctx.Value(originsKey{}) != nil {
		if out.Origins, err = w.origins(out.Held.Items); err != nil {
			return out, err
		}
	}

	out.Reads = report.Reads
	out.Truncated, out.Reason = report.Truncated, report.Reason
	return out, nil
}

// inventoryCollector gathers a subject's assets as inventory items, each
// asset once for each kind it is.
type inventoryCollector struct {
	held *inventory.Held
	// seen are the items added, by kind and key, at their place in
	// held.Items
	seen map[string]int
	// names are the name items, by the asset's ID, for their addresses.
	names map[string]int
}

func (c *inventoryCollector) add(k inventory.Kind, a graph.Asset, label string, derived bool, alt ...string) int {
	key, ok := inventory.Key(k, label)
	if !ok {
		return -1
	}
	if _, added := c.seen[string(k)+"\x00"+key]; added {
		return -1
	}
	c.seen[string(k)+"\x00"+key] = len(c.held.Items)
	it := inventory.Item{Kind: k, Key: key, Label: strings.TrimSpace(label), Type: a.Type, ID: a.ID,
		FirstStored: a.CreatedAt, LastSeen: a.LastSeen, Derived: derived}
	for _, v := range alt {
		if other, ok := inventory.Key(k, v); ok && other != key {
			it.Alt = append(it.Alt, other)
		}
	}
	c.held.Items = append(c.held.Items, it)
	return len(c.held.Items) - 1
}

func (c *inventoryCollector) domain(name string) {
	for _, d := range c.held.Domains {
		if d == name {
			return
		}
	}
	if name != "" {
		c.held.Domains = append(c.held.Domains, name)
	}
}

func (c *inventoryCollector) owner(org graph.Asset) {
	for _, name := range []string{graph.ContentString(org, "name"), graph.ContentString(org, "legal_name")} {
		known := name == ""
		for _, o := range c.held.Owners {
			known = known || o == name
		}
		if !known {
			c.held.Owners = append(c.held.Owners, name)
		}
	}
}

// asset adds the asset as the kind of item its type is; a type no
// inventory kind covers, and a person's, adds nothing.
func (c *inventoryCollector) asset(a graph.Asset, derived bool) {
	switch a.Type {
	case "FQDN":
		name := graph.FQDNName(a)
		if i := c.add(inventory.Name, a, name, derived); i >= 0 {
			if c.names == nil {
				c.names = map[string]int{}
			}
			c.names[a.ID] = i
		}
		// a name that is its own registered domain is a domain too
		if graph.RegisteredDomain(name) == name && !derived {
			c.add(inventory.Domain, a, name, false)
			c.domain(name)
		}
	case "DomainRecord":
		if name := strings.ToLower(graph.ContentString(a, "domain")); name != "" {
			c.add(inventory.Domain, a, name, derived)
			c.domain(name)
		}
	case "IPAddress":
		c.add(inventory.Address, a, graph.ContentString(a, "address"), derived)
	case "Netblock":
		cidr := graph.ContentString(a, "cidr")
		if c.add(inventory.Network, a, cidr, derived) >= 0 {
			if p, err := netip.ParsePrefix(cidr); err == nil {
				c.held.Networks = append(c.held.Networks, p.Masked())
			}
		}
	case "AutonomousSystem":
		c.add(inventory.ASN, a, graph.ContentString(a, "number"), derived)
	case "TLSCertificate":
		if i := c.add(inventory.Certificate, a, graph.ContentString(a, "serial_number"), derived,
			graph.ContentString(a, "public_key_sha256")); i >= 0 {
			c.held.Items[i].Expires, _ = inventory.ParseDate(graph.ContentString(a, "not_after"))
		}
	case "URL":
		c.add(inventory.URL, a, graph.ContentString(a, "url"), derived)
	case "CloudResource":
		// one of another kind, such as a function or a queue, is no bucket
		if semantics.BucketService(graph.ContentString(a, "service")) {
			c.add(inventory.Bucket, a, graph.ContentString(a, "name", "unique_id"), derived)
		}
	case "Account":
		// by its number: a user name could name a person
		c.add(inventory.Account, a, graph.ContentString(a, "account_number"), derived)
	case "Identifier":
		kind := strings.ToLower(graph.ContentString(a, "id_type"))
		for _, word := range accountIDTypes {
			if strings.Contains(kind, word) {
				c.add(inventory.Account, a, graph.ContentString(a, "id", "unique_id"), derived)
				break
			}
		}
	case "Product":
		c.add(inventory.Software, a, graph.ContentString(a, "product_name", "name"), derived)
	case "ProductRelease":
		// a release is its product's name and version: the product is
		// one item, with every version seen
		name := graph.ContentString(a, "name")
		c.add(inventory.Software, a, name, derived)
		c.version(name)
	case "Organization":
		c.add(inventory.Organization, a, graph.ContentString(a, "name"), derived, graph.ContentString(a, "legal_name"))
		c.owner(a)
	}
}

// version adds the version a release's name carries to its product's
// item.
func (c *inventoryCollector) version(release string) {
	c.addVersion(release, inventory.VersionOf(release))
}

// identified adds a product a service's headers or banner name, as the
// service's software, with the version they give.
func (c *inventoryCollector) identified(svc graph.Asset, p IdentifiedProduct) {
	if strings.TrimSpace(p.Product) == "" {
		return
	}
	c.add(inventory.Software, graph.Asset{Type: "Product", CreatedAt: svc.CreatedAt, LastSeen: svc.LastSeen},
		p.Product, false)
	c.addVersion(p.Product, p.Version)
}

// addVersion adds a version to the item of the product named, once.
func (c *inventoryCollector) addVersion(product, v string) {
	key, ok := inventory.Key(inventory.Software, product)
	if v = strings.TrimSpace(v); !ok || v == "" {
		return
	}
	i, ok := c.seen[string(inventory.Software)+"\x00"+key]
	if !ok {
		return
	}
	for _, have := range c.held.Items[i].Versions {
		if have == v {
			return
		}
	}
	c.held.Items[i].Versions = append(c.held.Items[i].Versions, v)
}

// pointsAt records that a name points at an address; an address the
// subject does not hold is kept to be matched, not as the subject's own.
func (c *inventoryCollector) pointsAt(name, address graph.Asset, derived bool) {
	key, ok := inventory.Key(inventory.Address, graph.ContentString(address, "address"))
	if !ok {
		return
	}
	if i, ok := c.names[name.ID]; ok {
		for _, have := range c.held.Items[i].Addresses {
			if have == key {
				return
			}
		}
		c.held.Items[i].Addresses = append(c.held.Items[i].Addresses, key)
	}
	c.asset(address, derived)
}

// service adds the service a host listens with, by the port relation's
// port and protocol, and reports whether it is new.
func (c *inventoryCollector) service(host, service graph.Asset, port graph.Relation) bool {
	number, proto, _ := strings.Cut(RelationDetail(port), "/")
	where := graph.FQDNName(host)
	if host.Type == "IPAddress" {
		where = graph.ContentString(host, "address")
		if strings.Contains(where, ":") {
			where = "[" + where + "]"
		}
	}
	if number == "" || where == "" {
		return false
	}
	label := where + ":" + number
	if proto = strings.ToLower(proto); proto != "" && proto != "tcp" {
		label = where + ":" + proto + ":" + number
	}
	i := c.add(inventory.Service, service, label, false)
	if i < 0 {
		return false
	}
	// the service is seen where and when its port was
	if !port.LastSeen.IsZero() {
		c.held.Items[i].FirstStored, c.held.Items[i].LastSeen = port.CreatedAt, port.LastSeen
	}
	return true
}

// ExportAssets gives the subject's own assets as the records amass export
// inventory writes, each with the first organization they are attributed
// to.
func (r InventoryReport) ExportAssets(at time.Time) []export.Asset {
	owner := ""
	if len(r.Held.Owners) > 0 {
		owner = r.Held.Owners[0]
	}
	out := make([]export.Asset, 0, len(r.Held.Items))
	for _, it := range r.Held.Items {
		if it.Derived {
			continue
		}
		rec := export.Asset{Schema: export.AssetSchema, Time: stampOf(at), Subject: graph.AssetLabel(r.Root),
			SubjectType: r.Root.Type, Kind: string(it.Kind), Asset: it.Label, AssetType: it.Type, AssetID: it.ID,
			Addresses: it.Addresses, Owner: owner, FirstStored: stampOf(it.FirstStored), LastSeen: stampOf(it.LastSeen)}
		if it.Kind == inventory.Organization {
			rec.Owner = ""
		}
		rec.Version = strings.Join(it.Versions, ", ")
		if !it.Expires.IsZero() {
			rec.Expires = stampOf(it.Expires)
		}
		out = append(out, rec)
	}
	return out
}
