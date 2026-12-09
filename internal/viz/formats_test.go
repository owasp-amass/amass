// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"slices"
	"strings"
	"testing"
)

// hostile is a label as a collected name could hold it: markup, quotes, a
// backslash and a line break.
const hostile = "evil\"</script><b>\\\n"

func hostileNodes() []Node {
	nodes := testNodes()
	nodes[1].Label, nodes[1].Title = hostile, hostile
	return nodes
}

// Every format carries every node and every edge that names nodes that are
// there, with the node's color.
func TestDataFormats(t *testing.T) {
	edges := append(testEdges(), Edge{From: 0, To: 7, Label: "dangling"})
	d := Data(testNodes(), edges)
	if len(d.Nodes) != 2 || len(d.Links) != 1 || d.Nodes[0].Color != "green" || d.Nodes[0].Degree != 1 {
		t.Fatalf("data = %+v", d)
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, testNodes(), edges); err != nil {
		t.Fatal(err)
	}
	var back GraphData
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || len(back.Nodes) != 2 || len(back.Links) != 1 ||
		back.Links[0].Label != "a_record" {
		t.Errorf("graph JSON = %s (%v)", buf.String(), err)
	}

	buf.Reset()
	if err := WriteCytoscape(&buf, testNodes(), edges); err != nil {
		t.Fatal(err)
	}
	var cy struct {
		Elements struct {
			Nodes []cyElement `json:"nodes"`
			Edges []cyElement `json:"edges"`
		} `json:"elements"`
	}
	if err := json.Unmarshal(buf.Bytes(), &cy); err != nil || len(cy.Elements.Nodes) != 2 ||
		len(cy.Elements.Edges) != 1 || cy.Elements.Edges[0].Data["source"] != "n0" {
		t.Errorf("Cytoscape JSON = %s (%v)", buf.String(), err)
	}

	buf.Reset()
	if err := WriteGraphML(&buf, hostileNodes(), edges); err != nil {
		t.Fatal(err)
	}
	var gm graphmlDoc
	if err := xml.Unmarshal(buf.Bytes(), &gm); err != nil || len(gm.Graph.Nodes) != 2 || len(gm.Graph.Edges) != 1 {
		t.Errorf("GraphML = %s (%v)", buf.String(), err)
	}
	if strings.Contains(buf.String(), "</script><b>") {
		t.Error("GraphML carries a label's markup unescaped")
	}

	buf.Reset()
	if err := WriteDOT(&buf, hostileNodes(), edges); err != nil {
		t.Fatal(err)
	}
	dot := buf.String()
	if !strings.HasPrefix(dot, "digraph amass {") || !strings.Contains(dot, "n0 -> n1") ||
		strings.Contains(dot, "n0 -> n7") {
		t.Errorf("DOT:\n%s", dot)
	}
	// the label's quote and backslash are escaped and its line break gone:
	// it stays inside its string
	if !strings.Contains(dot, `evil\"</script><b>\\ "`) || strings.Count(dot, "\n") != 8 {
		t.Errorf("DOT label not contained:\n%s", dot)
	}
}

// The 3D page carries its graph as JSON that no label can break out of,
// allows only its own script and the pinned library, and stacks the rings
// only when layered.
func TestWriteThree(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteThree(&buf, "n0nce", "footprint of owasp.org", hostileNodes(), testEdges(), nil); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	if strings.Contains(page, "</script><b>") || !strings.Contains(page, `</script>`) {
		t.Error("a label can end the page's script")
	}
	if !strings.Contains(page, `<script nonce="n0nce">`) ||
		!strings.Contains(page, `src="`+ThreeLibrary+`" integrity="`+ThreeIntegrity+`" crossorigin="anonymous"`) ||
		!strings.Contains(page, "var layers = [];") {
		t.Errorf("page:\n%s", page)
	}
	if strings.Contains(page, ".nodeLabel('") || strings.Contains(page, "innerHTML") {
		t.Error("the page inserts collected labels as HTML")
	}

	buf.Reset()
	if err := WriteThree(&buf, "n0nce", "correlation", testNodes(), testEdges(), Rings); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `var layers = ["organization","in_scope","admitted","candidate","rejected"];`) {
		t.Error("a layered page does not stack the rings")
	}

	if !strings.Contains(buf.String(), "var dims = 3;") || !strings.Contains(buf.String(), `var typeColors = {`) {
		t.Error("the page lacks its dimensions or its type colors")
	}
	buf.Reset()
	if err := WritePage(&buf, "n0nce", "correlation", testNodes(), testEdges(), Rings, 2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "var dims = 2;") {
		t.Error("a 2D page is not drawn flat")
	}

	policy := ThreePolicy("n0nce")
	if !strings.Contains(policy, "script-src 'nonce-n0nce' https://cdn.jsdelivr.net;") ||
		!strings.HasPrefix(policy, "default-src 'none';") || strings.Contains(policy, "unsafe-eval") {
		t.Errorf("policy = %s", policy)
	}
}

// A signal keeps its color in every drawing; a ring's color wins over its
// node's type.
func TestColors(t *testing.T) {
	// the color comes from the signal's name alone, so every drawing gives
	// it the same one
	first, again := SignalColor("dmarc-reports-to"), SignalColor("dmarc-reports-to")
	if first != again || !slices.Contains(signalPalette, first) {
		t.Errorf("signal colors %q and %q", first, again)
	}
	if SignalColor("") != "" {
		t.Error("an edge with no signal has a color")
	}
	if NodeColor(Node{Type: "FQDN", Ring: RingCandidate}) != ringColors[RingCandidate] ||
		NodeColor(Node{Type: "FQDN"}) != "green" || NodeColor(Node{Type: "Nothing"}) != "gray" {
		t.Error("node colors")
	}
}

// Each asset type has its own color, so the legend tells them apart.
func TestTypeColorsAreDistinct(t *testing.T) {
	seen := map[string]string{}
	for typ, color := range typeColors {
		if other, ok := seen[color]; ok {
			t.Errorf("%s and %s are both %s", typ, other, color)
		}
		seen[color] = typ
	}
}
