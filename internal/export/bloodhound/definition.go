// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package bloodhound

import (
	"encoding/json"
	"io"
)

// The extension definition BloodHound installs (on its OpenGraph
// Management page) so that the graphs Amass writes are structured ones:
// what each kind of node and edge is, which edges a path may follow, the
// panels a node shows and saved queries. It is the same for every
// subject, and holds nothing about one.
const (
	// Namespace begins every kind the definition declares.
	Namespace = "Amass"
	// definitionName tells the extension from every other: BloodHound
	// replaces an installed definition of the same name.
	definitionName = "OWASP_Amass"
	// DefinitionVersion is the version of the definition; it changes
	// when the kinds, the edges or what a path may follow do.
	DefinitionVersion = "v1.0.0"
)

// Definition is an extension definition, as BloodHound reads one.
type Definition struct {
	Schema struct {
		Name        string `json:"name"`
		DisplayName string `json:"display_name"`
		Version     string `json:"version"`
		Namespace   string `json:"namespace"`
	} `json:"schema"`
	NodeKinds         []NodeKind         `json:"node_kinds"`
	RelationshipKinds []RelationshipKind `json:"relationship_kinds"`
	Environments      []Environment      `json:"environments"`
	Findings          []any              `json:"relationship_findings"`
	Queries           []Query            `json:"queries"`
}

// NodeKind is a kind of node.
type NodeKind struct {
	Name          string           `json:"name"`
	DisplayName   string           `json:"display_name"`
	Description   string           `json:"description"`
	IsDisplayKind bool             `json:"is_display_kind"`
	Icon          string           `json:"icon"`
	Color         string           `json:"color"`
	Info          map[string]Panel `json:"info"`
}

// RelationshipKind is a kind of edge, and whether a path may follow it.
type RelationshipKind struct {
	Name          string           `json:"name"`
	Description   string           `json:"description"`
	IsTraversable bool             `json:"is_traversable"`
	Info          map[string]Panel `json:"info"`
}

// Panel is a section of a node's panel: Markdown, with a Go template
// that reads the node's properties.
type Panel struct {
	Title    string `json:"title"`
	Position int    `json:"position"`
	Markdown struct {
		Content string `json:"content"`
	} `json:"markdown"`
}

// Environment is the kind of node a graph hangs from, and the source
// kind its nodes carry.
type Environment struct {
	EnvironmentKind string   `json:"environment_kind"`
	SourceKind      string   `json:"source_kind"`
	PrincipalKinds  []string `json:"principal_kinds"`
}

// Query is a saved query. BloodHound takes read-only ones only.
type Query struct {
	Key         string `json:"query_key"`
	Name        string `json:"name"`
	Query       string `json:"query"`
	Description string `json:"description"`
	Category    string `json:"category"`
}

// panel makes a one-section panel.
func panel(title, content string) map[string]Panel {
	p := Panel{Title: title}
	p.Markdown.Content = content
	return map[string]Panel{"amass": p}
}

// seenPanel is what a node Amass saw says: whether the subject holds it
// and when Amass first stored it and last saw it.
const seenPanel = "**Held by the subject:** {{ .Properties.held }}" +
	"{{ with .Properties.lastseenbyamass }}\n\n**Last seen by Amass:** {{ . }}{{ end }}" +
	"{{ with .Properties.firststored }}\n\n**First stored:** {{ . }}{{ end }}"

// The edges a path may follow: from the subject to what it holds, from a
// name to its addresses, from a host to its services, and from an asset
// to its findings. A path does not follow an edge to a network or a
// system, which says where an address is, nor one from a finding back to
// its asset.
var traversable = map[string]bool{EdgeHolds: true, EdgeResolvesTo: true, EdgeExposes: true, EdgeHasFinding: true}

// NewDefinition is the extension definition of the graphs Build makes.
func NewDefinition() Definition {
	var d Definition
	d.Schema.Name, d.Schema.DisplayName = definitionName, "OWASP Amass"
	d.Schema.Version, d.Schema.Namespace = DefinitionVersion, Namespace
	d.NodeKinds = []NodeKind{
		{Name: KindSubject, DisplayName: "Amass Subject", Description: "The domain or organization Amass was asked " +
			"about", Icon: "building", Color: "#1F4E79",
			Info: panel("Subject", "**Subject:** {{ .Properties.name }}{{ with .Properties.subjecttype }} ({{ . }}){{ end }}")},
		{Name: KindName, DisplayName: "Amass Name", Description: "A host name", Icon: "globe", Color: "#2E86C1",
			Info: panel("Name", seenPanel)},
		{Name: KindAddress, DisplayName: "Amass Address", Description: "An IP address", Icon: "location-dot",
			Color: "#17A589", Info: panel("Address", "**Version:** {{ .Properties.version }}\n\n"+seenPanel)},
		{Name: KindNetwork, DisplayName: "Amass Network", Description: "A network the subject holds",
			Icon: "network-wired", Color: "#7D3C98", Info: panel("Network", "**Network:** {{ .Properties.cidr }}")},
		{Name: KindSystem, DisplayName: "Amass Autonomous System", Description: "The autonomous system that " +
			"announces a network or an address", Icon: "tower-broadcast", Color: "#6C3483",
			Info: panel("Autonomous system", "**Number:** {{ .Properties.number }}\n\n**Held by the subject:** "+
				"{{ .Properties.held }}")},
		{Name: KindService, DisplayName: "Amass Service", Description: "A TCP service, where it listens",
			Icon: "plug", Color: "#CA6F1E", Info: panel("Service", "**Listens on:** {{ .Properties.host }} port "+
				"{{ .Properties.port }} ({{ .Properties.protocol }})"+
				"{{ with .Properties.lastseenbyamass }}\n\n**Last seen by Amass:** {{ . }}{{ end }}")},
		{Name: KindFinding, DisplayName: "Amass Finding", Description: "Something Amass found about an asset, " +
			"from what can be seen from outside; it was not tested", Icon: "triangle-exclamation", Color: "#C0392B",
			Info: panel("Finding", "**Severity:** {{ .Properties.severity }}"+
				"{{ with .Properties.vulnerability }}\n\n**Vulnerability:** {{ . }}{{ end }}"+
				"{{ with .Properties.knownexploited }}\n\n**Known to be exploited**{{ end }}"+
				"{{ with .Properties.detail }}\n\n{{ . }}{{ end }}"+
				"{{ with .Properties.attackstep }}\n\n**Attack step:** {{ . }}{{ end }}"+
				"{{ with .Properties.tactic }}\n\n**MITRE ATT&CK tactic:** {{ . }}{{ end }}"+
				"{{ with .Properties.fix }}\n\n**Fix:** {{ . }}{{ end }}"+
				"\n\nThe severity is how likely an attacker is to use the finding, not a measured risk.")},
	}
	edges := []struct{ name, description string }{
		{EdgeHolds, "The subject holds the asset"},
		{EdgeResolvesTo, "The name points at the address"},
		{EdgeInNetwork, "The address is in the subject's network"},
		{EdgeAnnouncedBy, "The autonomous system announces the network or the address"},
		{EdgeExposes, "The service listens on the host"},
		{EdgeAffects, "The finding is about the asset"},
		{EdgeHasFinding, "The asset has the finding"},
	}
	for i := range d.NodeKinds {
		d.NodeKinds[i].IsDisplayKind = true
	}
	for _, e := range edges {
		d.RelationshipKinds = append(d.RelationshipKinds, RelationshipKind{Name: e.name, Description: e.description,
			IsTraversable: traversable[e.name], Info: map[string]Panel{}})
	}
	d.Environments = []Environment{{EnvironmentKind: KindSubject, SourceKind: SourceKind, PrincipalKinds: []string{}}}
	d.Findings = []any{}
	reach := "[:" + EdgeHolds + "|" + EdgeResolvesTo + "|" + EdgeExposes + "|" + EdgeHasFinding + "*1..4]"
	d.Queries = []Query{
		{Key: Namespace + "_high-findings", Name: "High-severity findings", Category: "OWASP Amass",
			Query:       "MATCH (f:" + KindFinding + ") WHERE f.severity = 'high' RETURN f",
			Description: "Every finding Amass rates high."},
		{Key: Namespace + "_paths-to-high-findings", Name: "Paths from the subject to high-severity findings",
			Category: "OWASP Amass",
			Query: "MATCH p=(:" + KindSubject + ")-" + reach + "->(f:" + KindFinding + ") WHERE f.severity = 'high' " +
				"RETURN p",
			Description: "How the subject's assets lead to each finding Amass rates high."},
		{Key: Namespace + "_known-exploited", Name: "Known exploited vulnerabilities", Category: "OWASP Amass",
			Query:       "MATCH p=()-[:" + EdgeHasFinding + "]->(f:" + KindFinding + ") WHERE f.knownexploited = true RETURN p",
			Description: "Findings of a vulnerability known to be exploited, on the asset that has it."},
		{Key: Namespace + "_exposed-services", Name: "Exposed services", Category: "OWASP Amass",
			Query:       "MATCH p=()-[:" + EdgeExposes + "]->(:" + KindService + ") RETURN p",
			Description: "Every TCP service Amass saw, on its host."},
		{Key: Namespace + "_not-held", Name: "Names and addresses the subject does not hold", Category: "OWASP Amass",
			Query: "MATCH (n) WHERE (n:" + KindName + " OR n:" + KindAddress + ") AND n.held = false RETURN n",
			Description: "A provider's address a name points at, or another party's name a finding is about, " +
				"such as a look-alike domain."},
	}
	return d
}

// WriteDefinition writes the extension definition as BloodHound reads it.
func WriteDefinition(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(NewDefinition())
}
