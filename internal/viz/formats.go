// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// DataNode is a node as the graph JSON carries it.
type DataNode struct {
	ID     int    `json:"id"`
	Type   string `json:"type"`
	Label  string `json:"label"`
	Title  string `json:"title"`
	Color  string `json:"color"`
	Ring   string `json:"ring,omitempty"`
	Score  int    `json:"score,omitempty"`
	Layer  string `json:"layer,omitempty"`
	Group  string `json:"group,omitempty"`
	Degree int    `json:"degree"`
}

// DataLink is an edge as the graph JSON carries it.
type DataLink struct {
	Source int    `json:"source"`
	Target int    `json:"target"`
	Label  string `json:"label"`
	Kind   string `json:"kind,omitempty"`
	Color  string `json:"color,omitempty"`
	// Derived marks a line of the view's own, standing for the stored
	// relations StandsFor names (Edge.Derived).
	Derived   bool   `json:"derived,omitempty"`
	StandsFor string `json:"stands_for,omitempty"`
}

// GraphData is a drawing as plain data: nodes and links, each with its
// color, for any client to draw (3d-force-graph, D3, Observable, a
// notebook).
type GraphData struct {
	Nodes []DataNode `json:"nodes"`
	Links []DataLink `json:"links"`
}

// Data returns the drawing as plain data. An edge that names a node that is
// not there is left out.
func Data(nodes []Node, edges []Edge) GraphData {
	d := GraphData{Nodes: make([]DataNode, 0, len(nodes)), Links: make([]DataLink, 0, len(edges))}
	for i, n := range nodes {
		d.Nodes = append(d.Nodes, DataNode{ID: i, Type: n.Type, Label: n.Label, Title: n.Title, Color: NodeColor(n),
			Ring: n.Ring, Score: n.Score, Layer: n.Layer, Group: n.Group})
	}
	for _, e := range edges {
		if !validEdge(e, len(nodes)) {
			continue
		}
		l := DataLink{Source: e.From, Target: e.To, Label: e.Label, Kind: e.Kind, Color: SignalColor(e.Kind),
			Derived: e.Derived}
		if e.Derived {
			l.StandsFor = e.Title
		}
		d.Links = append(d.Links, l)
		d.Nodes[e.From].Degree++
		d.Nodes[e.To].Degree++
	}
	return d
}

func validEdge(e Edge, n int) bool {
	return e.From >= 0 && e.From < n && e.To >= 0 && e.To < n
}

// WriteJSON writes the drawing as graph JSON: {"nodes": [...], "links": [...]}.
func WriteJSON(w io.Writer, nodes []Node, edges []Edge) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(Data(nodes, edges))
}

type cyElement struct {
	Data map[string]any `json:"data"`
}

// WriteCytoscape writes the drawing as Cytoscape JSON (.cyjs), which
// Cytoscape and Cytoscape.js import.
func WriteCytoscape(w io.Writer, nodes []Node, edges []Edge) error {
	d := Data(nodes, edges)
	var doc struct {
		Elements struct {
			Nodes []cyElement `json:"nodes"`
			Edges []cyElement `json:"edges"`
		} `json:"elements"`
	}
	doc.Elements.Nodes, doc.Elements.Edges = []cyElement{}, []cyElement{}
	for _, n := range d.Nodes {
		data := map[string]any{"id": fmt.Sprintf("n%d", n.ID), "name": n.Label, "type": n.Type, "title": n.Title,
			"color": n.Color, "degree": n.Degree}
		if n.Ring != "" {
			data["ring"], data["score"] = n.Ring, n.Score
		}
		if n.Layer != "" {
			data["layer"], data["group"] = n.Layer, n.Group
		}
		doc.Elements.Nodes = append(doc.Elements.Nodes, cyElement{Data: data})
	}
	for i, l := range d.Links {
		data := map[string]any{"id": fmt.Sprintf("e%d", i), "source": fmt.Sprintf("n%d", l.Source),
			"target": fmt.Sprintf("n%d", l.Target), "label": l.Label}
		if l.Kind != "" {
			data["kind"], data["color"] = l.Kind, l.Color
		}
		if l.Derived {
			data["derived"], data["stands_for"] = true, l.StandsFor
		}
		doc.Elements.Edges = append(doc.Elements.Edges, cyElement{Data: data})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

type graphmlKey struct {
	ID   string `xml:"id,attr"`
	For  string `xml:"for,attr"`
	Name string `xml:"attr.name,attr"`
	Type string `xml:"attr.type,attr"`
}

type graphmlData struct {
	Key   string `xml:"key,attr"`
	Value string `xml:",chardata"`
}

type graphmlNode struct {
	ID   string        `xml:"id,attr"`
	Data []graphmlData `xml:"data"`
}

type graphmlEdge struct {
	ID     string        `xml:"id,attr"`
	Source string        `xml:"source,attr"`
	Target string        `xml:"target,attr"`
	Data   []graphmlData `xml:"data"`
}

type graphmlDoc struct {
	XMLName xml.Name     `xml:"graphml"`
	XMLNS   string       `xml:"xmlns,attr"`
	Keys    []graphmlKey `xml:"key"`
	Graph   struct {
		ID          string        `xml:"id,attr"`
		EdgeDefault string        `xml:"edgedefault,attr"`
		Nodes       []graphmlNode `xml:"node"`
		Edges       []graphmlEdge `xml:"edge"`
	} `xml:"graph"`
}

// WriteGraphML writes the drawing as GraphML, which yEd, Cytoscape, Gephi
// and NetworkX read.
func WriteGraphML(w io.Writer, nodes []Node, edges []Edge) error {
	d := Data(nodes, edges)
	doc := graphmlDoc{XMLNS: "http://graphml.graphdrawing.org/xmlns", Keys: []graphmlKey{
		{"type", "node", "type", "string"}, {"label", "node", "label", "string"},
		{"title", "node", "title", "string"}, {"color", "node", "color", "string"},
		{"ring", "node", "ring", "string"}, {"score", "node", "score", "int"},
		{"layer", "node", "layer", "string"}, {"group", "node", "group", "string"},
		{"elabel", "edge", "label", "string"}, {"kind", "edge", "kind", "string"},
		{"stands_for", "edge", "stands_for", "string"},
	}}
	doc.Graph.ID, doc.Graph.EdgeDefault = "amass", "directed"
	for _, n := range d.Nodes {
		data := []graphmlData{{"type", n.Type}, {"label", n.Label}, {"title", n.Title}, {"color", n.Color}}
		if n.Ring != "" {
			data = append(data, graphmlData{"ring", n.Ring}, graphmlData{"score", fmt.Sprint(n.Score)})
		}
		if n.Layer != "" {
			data = append(data, graphmlData{"layer", n.Layer}, graphmlData{"group", n.Group})
		}
		doc.Graph.Nodes = append(doc.Graph.Nodes, graphmlNode{ID: fmt.Sprintf("n%d", n.ID), Data: data})
	}
	for i, l := range d.Links {
		data := []graphmlData{{"elabel", l.Label}}
		if l.Kind != "" {
			data = append(data, graphmlData{"kind", l.Kind})
		}
		if l.Derived {
			data = append(data, graphmlData{"stands_for", l.StandsFor})
		}
		doc.Graph.Edges = append(doc.Graph.Edges, graphmlEdge{ID: fmt.Sprintf("e%d", i),
			Source: fmt.Sprintf("n%d", l.Source), Target: fmt.Sprintf("n%d", l.Target), Data: data})
	}

	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// WriteDOT writes the drawing in Graphviz DOT, for static layouts such as
// `dot -Tsvg` or `sfdp -Tpng`.
func WriteDOT(w io.Writer, nodes []Node, edges []Edge) error {
	d := Data(nodes, edges)
	var b strings.Builder
	b.WriteString("digraph amass {\n")
	b.WriteString("  graph [overlap=false, splines=true];\n")
	b.WriteString("  node [colorscheme=svg, style=filled, fontname=\"Helvetica\"];\n")
	b.WriteString("  edge [colorscheme=svg, fontname=\"Helvetica\", fontsize=10];\n")
	for _, n := range d.Nodes {
		fmt.Fprintf(&b, "  n%d [label=%s, fillcolor=%s];\n", n.ID, dotQuote(n.Type+": "+n.Label), dotQuote(n.Color))
	}
	for _, l := range d.Links {
		attrs := "label=" + dotQuote(l.Label)
		if l.Color != "" {
			attrs += ", color=" + dotQuote(l.Color)
		}
		// a line of the view's own is dashed, as the explorer draws it
		if l.Derived {
			attrs += ", style=dashed, tooltip=" + dotQuote(l.StandsFor)
		}
		fmt.Fprintf(&b, "  n%d -> n%d [%s];\n", l.Source, l.Target, attrs)
	}
	b.WriteString("}\n")

	_, err := io.WriteString(w, b.String())
	return err
}

// dotQuote returns s as a DOT quoted string. Collected text can hold quotes,
// backslashes and line breaks: a quote and a backslash are escaped and any
// other control character becomes a space, so no label can end the string
// or the statement it is in.
func dotQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case unicode.IsControl(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
