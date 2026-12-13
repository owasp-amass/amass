// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package bloodhound writes what Amass holds for a subject as a graph
// BloodHound ingests (its OpenGraph payload): the subject, its names,
// addresses, networks, autonomous systems and services as nodes, how
// they connect as edges, and each finding as a node on the asset it is
// about. A payload alone gives BloodHound a generic graph, which it can
// search and query; its pathfinding needs the extension definition
// WriteDefinition writes, installed in BloodHound once. No person is a
// node, and none is named.
//
// A node's ID is a hash, the same for the same asset in every export:
// BloodHound allows no colon in one, and an address, a service and a
// network all have them. Every kind and every edge is prefixed Amass_,
// and every node also carries the source kind Amass, by which BloodHound
// finds and removes what a source gave it.
package bloodhound

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/targets"
	"github.com/owasp-amass/amass/v5/internal/inventory"
)

// SourceKind is the kind BloodHound adds to every node of a payload.
const SourceKind = "Amass"

// The kinds of node, and of edge.
const (
	KindSubject = "Amass_Subject"
	KindName    = "Amass_Name"
	KindAddress = "Amass_Address"
	KindNetwork = "Amass_Network"
	KindSystem  = "Amass_AutonomousSystem"
	KindService = "Amass_Service"
	KindFinding = "Amass_Finding"

	EdgeHolds       = "Amass_Holds"
	EdgeResolvesTo  = "Amass_ResolvesTo"
	EdgeInNetwork   = "Amass_InNetwork"
	EdgeAnnouncedBy = "Amass_AnnouncedBy"
	EdgeExposes     = "Amass_Exposes"
	EdgeAffects     = "Amass_Affects"
	// EdgeHasFinding runs the other way from EdgeAffects, from the asset
	// to the finding, so that a path from the subject can end at one.
	EdgeHasFinding = "Amass_HasFinding"
)

// What a graph holds, as -include names it.
const (
	IncludeAll      = "all"
	IncludeAssets   = "assets"
	IncludeFindings = "findings"
)

// Includes lists what a graph can be asked to hold.
func Includes() []string { return []string{IncludeAll, IncludeAssets, IncludeFindings} }

// Input is what a graph is made from.
type Input struct {
	Subject, SubjectType string
	At                   time.Time
	// Held is what the subject holds, and List what of it a graph may
	// hold: its names, addresses, networks and services (targets.Build).
	Held inventory.Held
	List targets.List
	// Origins give the number of the autonomous system that announces an
	// address or a network, by the item's key.
	Origins map[string]string
	// Findings are what was found, and Named what each may be called
	// (export.Identify over every finding of the subject).
	Findings []export.Finding
	Named    []export.Named
}

// Options say what a graph holds.
type Options struct {
	// Include is all (when empty), assets or findings. A graph of
	// findings still holds the assets they are about.
	Include string
}

// read gives whether the assets and the findings are held.
func (o Options) read() (assets, findings bool, err error) {
	switch strings.ToLower(strings.TrimSpace(o.Include)) {
	case "", IncludeAll:
		return true, true, nil
	case IncludeAssets:
		return true, false, nil
	case IncludeFindings:
		return false, true, nil
	}
	return false, false, fmt.Errorf("-include %q: a BloodHound graph holds %s", o.Include, strings.Join(Includes(), ", "))
}

// Check refuses what a graph cannot be asked to hold.
func (o Options) Check() error {
	_, _, err := o.read()
	return err
}

// Reads reports whether the graph holds the assets and the findings, so
// that what it does not hold is not read.
func (o Options) Reads() (assets, findings bool) {
	assets, findings, _ = o.read()
	return assets, findings
}

// Node is a node of the payload.
type Node struct {
	ID         string         `json:"id"`
	Kinds      []string       `json:"kinds"`
	Properties map[string]any `json:"properties"`
}

// Edge is an edge of the payload, between two nodes by their IDs.
type Edge struct {
	Kind  string   `json:"kind"`
	Start endpoint `json:"start"`
	End   endpoint `json:"end"`
}

type endpoint struct {
	Value   string `json:"value"`
	MatchBy string `json:"match_by"`
}

// Graph is a payload to write.
type Graph struct {
	Nodes []Node
	Edges []Edge
}

// Count is how many nodes of a kind the graph holds.
func (g Graph) Count(kind string) int {
	n := 0
	for _, node := range g.Nodes {
		if node.Kinds[0] == kind {
			n++
		}
	}
	return n
}

// Write writes the payload.
func (g Graph) Write(w io.Writer) error {
	type graph struct {
		Nodes []Node `json:"nodes"`
		Edges []Edge `json:"edges"`
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Metadata map[string]string `json:"metadata"`
		Graph    graph             `json:"graph"`
	}{Metadata: map[string]string{"source_kind": SourceKind}, Graph: graph(g)})
}

// ID is the ID of the node of an asset: the same in every export, and
// without the colons an address or a service is written with.
func ID(kind, key string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + strings.ToLower(strings.TrimSpace(key))))
	return "amass-" + hex.EncodeToString(sum[:16])
}

type builder struct {
	in    Input
	nodes map[string]Node
	order []string
	edges map[string]Edge
	// ids are the nodes of the assets, by kind and key
	ids     map[string]string
	subject string
	// items are what the subject has, by kind and key, and allowed what
	// of it the list lets a graph hold, by the list's kind and line
	items   map[string]inventory.Item
	allowed map[string]bool
}

// Build makes the graph.
func Build(in Input, opt Options) (Graph, error) {
	assets, findings, err := opt.read()
	if err != nil {
		return Graph{}, err
	}
	b := &builder{in: in, nodes: map[string]Node{}, edges: map[string]Edge{}, ids: map[string]string{},
		items: map[string]inventory.Item{}, allowed: map[string]bool{}}
	for _, it := range in.Held.Items {
		b.items[string(it.Kind)+"\x00"+it.Key] = it
	}
	at := 0
	for _, kind := range in.List.Kinds {
		for _, line := range in.List.Lines[at : at+in.List.Count[kind]] {
			b.allowed[kind+"\x00"+line] = true
		}
		at += in.List.Count[kind]
	}
	b.subject = b.node(KindSubject, in.SubjectType+" "+in.Subject, in.Subject, map[string]any{
		"subjecttype": strings.ToLower(in.SubjectType)})
	b.assets(assets)
	if findings {
		b.findings()
	}
	out := Graph{Nodes: make([]Node, 0, len(b.order)), Edges: make([]Edge, 0, len(b.edges))}
	for _, id := range b.order {
		out.Nodes = append(out.Nodes, b.nodes[id])
	}
	for _, e := range b.edges {
		out.Edges = append(out.Edges, e)
	}
	sort.Slice(out.Edges, func(i, j int) bool {
		x, y := out.Edges[i], out.Edges[j]
		if x.Kind != y.Kind {
			return x.Kind < y.Kind
		}
		if x.Start.Value != y.Start.Value {
			return x.Start.Value < y.Start.Value
		}
		return x.End.Value < y.End.Value
	})
	return out, nil
}

// node adds a node once and returns its ID.
func (b *builder) node(kind, key, name string, properties map[string]any) string {
	id := ID(kind, key)
	if _, ok := b.nodes[id]; ok {
		return id
	}
	properties["name"] = name
	properties["subject"] = b.in.Subject
	properties["source"] = "OWASP Amass"
	properties["exported"] = b.in.At.UTC().Format(time.RFC3339)
	b.nodes[id] = Node{ID: id, Kinds: []string{kind}, Properties: properties}
	b.order = append(b.order, id)
	b.ids[kind+"\x00"+key] = id
	return id
}

func (b *builder) edge(kind, from, to string) {
	if from == "" || to == "" {
		return
	}
	b.edges[kind+"\x00"+from+"\x00"+to] = Edge{Kind: kind, Start: endpoint{Value: from, MatchBy: "id"},
		End: endpoint{Value: to, MatchBy: "id"}}
}

// seen adds when an item was first stored and last seen. BloodHound sets
// a property called lastseen itself, so this one has another name.
func seen(properties map[string]any, it inventory.Item) map[string]any {
	if !it.FirstStored.IsZero() {
		properties["firststored"] = it.FirstStored.UTC().Format(time.RFC3339)
	}
	if !it.LastSeen.IsZero() {
		properties["lastseenbyamass"] = it.LastSeen.UTC().Format(time.RFC3339)
	}
	if it.ID != "" {
		properties["assetid"] = it.ID
	}
	return properties
}

// system adds the autonomous system of a number, and returns its node.
func (b *builder) system(number string, held bool) string {
	if number == "" {
		return ""
	}
	n, _ := strconv.Atoi(number)
	id := b.node(KindSystem, number, "AS"+number, map[string]any{"number": n, "held": held})
	if held {
		b.nodes[id].Properties["held"] = true
		b.edge(EdgeHolds, b.subject, id)
	}
	return id
}

// assets adds the assets the list allows and how they connect. With
// every false it adds none: a graph of findings alone gets the node of
// an asset when a finding is about it.
func (b *builder) assets(every bool) {
	if !every {
		return
	}
	var networks []netip.Prefix
	for _, it := range b.in.Held.Items {
		switch {
		case it.Kind == inventory.ASN && !it.Derived:
			b.system(it.Key, true)
		case it.Kind == inventory.Network && b.allowed[targets.Networks+"\x00"+it.Key]:
			p, err := netip.ParsePrefix(it.Key)
			if err != nil {
				continue
			}
			id := b.node(KindNetwork, it.Key, it.Key, seen(map[string]any{"cidr": it.Key}, it))
			b.edge(EdgeHolds, b.subject, id)
			b.edge(EdgeAnnouncedBy, id, b.system(b.in.Origins[it.Key], false))
			networks = append(networks, p)
		}
	}
	for _, it := range b.in.Held.Items {
		if it.Kind != inventory.Address || !b.allowed[targets.Addresses+"\x00"+it.Key] {
			continue
		}
		id, a := b.address(it.Key)
		if id == "" {
			continue
		}
		if !it.Derived {
			b.edge(EdgeHolds, b.subject, id)
		}
		// the most specific of the subject's networks that holds it, or
		// else the system that announces it
		best := netip.Prefix{}
		for _, p := range networks {
			if p.Contains(a) && (!best.IsValid() || p.Bits() > best.Bits()) {
				best = p
			}
		}
		if best.IsValid() {
			b.edge(EdgeInNetwork, id, b.ids[KindNetwork+"\x00"+best.String()])
		} else {
			b.edge(EdgeAnnouncedBy, id, b.system(b.in.Origins[it.Key], false))
		}
	}
	for _, it := range b.in.Held.Items {
		if it.Kind != inventory.Name || it.Derived || !b.allowed[targets.Names+"\x00"+it.Key] {
			continue
		}
		id := b.name(it.Key)
		b.edge(EdgeHolds, b.subject, id)
		for _, address := range it.Addresses {
			b.edge(EdgeResolvesTo, id, b.ids[KindAddress+"\x00"+address])
		}
	}
	for _, e := range b.in.List.Endpoints {
		b.edge(EdgeExposes, b.host(e.Host), b.service(e))
	}
}

// held gives what the subject has of a kind under a key, and whether it
// holds it itself: not what Amass knows only through another asset, and
// not what it does not have at all.
func (b *builder) held(kind inventory.Kind, key string) (inventory.Item, bool) {
	it, ok := b.items[string(kind)+"\x00"+key]
	return it, ok && !it.Derived
}

// name adds the node of a name by its key, marked by whether the subject
// holds it: a name a finding is about may be another party's.
func (b *builder) name(key string) string {
	it, held := b.held(inventory.Name, key)
	return b.node(KindName, key, key, seen(map[string]any{"held": held}, it))
}

// address adds the node of an address by its key, marked by whether the
// subject holds it, and gives the address; a key that is no address
// gets no node.
func (b *builder) address(key string) (string, netip.Addr) {
	a, err := netip.ParseAddr(key)
	if err != nil {
		return "", a
	}
	version := 4
	if a.Is6() {
		version = 6
	}
	it, held := b.held(inventory.Address, key)
	return b.node(KindAddress, key, key, seen(map[string]any{"address": key, "version": version, "held": held}, it)), a
}

// host is the node of a host, a name or an address, when it has one.
func (b *builder) host(host string) string {
	if id, ok := b.ids[KindAddress+"\x00"+host]; ok {
		return id
	}
	return b.ids[KindName+"\x00"+strings.ToLower(host)]
}

// written is where a service listens, as a finding and the inventory
// write it: host:port, with a version 6 address in brackets.
func written(e targets.Endpoint) string {
	if strings.Contains(e.Host, ":") {
		return "[" + e.Host + "]:" + strconv.Itoa(e.Port)
	}
	return strings.ToLower(e.Host) + ":" + strconv.Itoa(e.Port)
}

// service adds the node of a service: where it listens.
func (b *builder) service(e targets.Endpoint) string {
	written := written(e)
	properties := map[string]any{"host": e.Host, "port": e.Port, "protocol": "tcp"}
	if !e.LastSeen.IsZero() {
		properties["lastseenbyamass"] = e.LastSeen.UTC().Format(time.RFC3339)
	}
	if e.ID != "" {
		properties["assetid"] = e.ID
	}
	return b.node(KindService, written, written, properties)
}

// findings adds each finding as a node, on the node of the asset it is
// about: its service, or else its host, or else the subject. A host
// that is no node yet is added: in a graph of findings alone, and when
// it is a name or an address the subject does not have (a look-alike
// domain, another party's mail server), marked as not held.
func (b *builder) findings() {
	services := map[string]targets.Endpoint{}
	for _, e := range b.in.List.Endpoints {
		services[written(e)] = e
	}
	for i, f := range b.in.Findings {
		named := b.in.Named[i]
		properties := map[string]any{"title": f.Title, "severity": f.Severity, "lens": f.Lens, "findingkind": f.Kind,
			"rule": named.Rule}
		text := map[string]string{"asset": named.Asset, "detail": f.Detail, "vulnerability": f.Vulnerability,
			"software": f.Software, "attackstep": f.AttackStep, "tactic": f.Tactic, "fix": f.Fix}
		for key, value := range text {
			if value != "" {
				properties[key] = value
			}
		}
		if len(f.Techniques) > 0 {
			properties["techniques"] = f.Techniques
		}
		if f.Count > 0 {
			properties["count"] = f.Count
		}
		if f.CVSS > 0 {
			properties["cvss"] = f.CVSS
		}
		if f.KnownExploited {
			properties["knownexploited"] = true
		}
		name := f.Title
		if named.Asset != "" {
			name += ": " + named.Asset
		}
		id := b.node(KindFinding, named.Fingerprint, name, properties)
		about := b.about(named, f, services)
		b.edge(EdgeAffects, id, about)
		b.edge(EdgeHasFinding, about, id)
	}
}

// about is the node a finding is about.
func (b *builder) about(named export.Named, f export.Finding, services map[string]targets.Endpoint) string {
	for _, where := range []string{named.Asset, f.Via} {
		if e, ok := services[strings.ToLower(strings.TrimSpace(where))]; ok {
			return b.service(e)
		}
	}
	host := export.HostOf(named, f)
	if key, ok := inventory.AddressKey(host); ok {
		// an address the subject has that the list left out (one that is
		// not its own, when only its own are asked for) is no node
		if _, has := b.items[string(inventory.Address)+"\x00"+key]; has && !b.allowed[targets.Addresses+"\x00"+key] {
			return b.subject
		}
		if id, _ := b.address(key); id != "" {
			return id
		}
	} else if key, ok := inventory.NameKey(host); ok {
		return b.name(key)
	}
	return b.subject
}
