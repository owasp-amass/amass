// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package viz

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// d3Data returns the graph a D3 page carries, as a browser would read it.
func d3Data(t *testing.T, page string) d3Graph {
	t.Helper()

	const start = "var graph = "
	i := strings.Index(page, start)
	if i < 0 {
		t.Fatal("the page has no graph")
	}
	rest := page[i+len(start):]
	end := strings.Index(rest, ";\n")
	if end < 0 {
		t.Fatal("the graph does not end")
	}

	var g d3Graph
	if err := json.Unmarshal([]byte(rest[:end]), &g); err != nil {
		t.Fatalf("the graph is not JSON: %v\n%s", err, rest[:end])
	}
	return g
}

func TestWriteD3Data(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteD3Data(&buf, "n0nce", testNodes(), testEdges()); err != nil {
		t.Fatal(err)
	}

	g := d3Data(t, buf.String())
	if len(g.Nodes) != 2 || g.Nodes[0].Label != "FQDN: owasp.org" || g.Nodes[0].Color != "green" ||
		g.Nodes[0].Num != 1 || g.Nodes[1].ID != 1 {
		t.Errorf("nodes = %+v", g.Nodes)
	}
	if len(g.Edges) != 1 || g.Edges[0] != (d3Edge{Source: 0, Target: 1, Label: "a_record"}) {
		t.Errorf("edges = %+v", g.Edges)
	}
	if !strings.Contains(buf.String(), "max = 1,") {
		t.Error("the page does not carry the largest number of relations")
	}
	// the page's own script carries the nonce its policy names
	if !strings.Contains(buf.String(), `<script nonce="n0nce">`) ||
		!strings.Contains(D3Policy("n0nce"), "script-src 'nonce-n0nce' https://cdn.jsdelivr.net;") {
		t.Error("the page's script and its policy do not share the nonce")
	}
	// the library runs only as the pinned file
	if !strings.Contains(buf.String(), `<script src="`+D3Library+`" integrity="`+D3Integrity+
		`" crossorigin="anonymous"></script>`) {
		t.Error("the D3 library is not pinned to its digest")
	}

	// no nodes: the page still carries a graph the script can read
	buf.Reset()
	if err := WriteD3Data(&buf, "n0nce", nil, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `var graph = {"nodes":[],"edges":[]};`) {
		t.Error("an empty graph is not two empty lists")
	}
}

// A title is collected data: whatever a registry, a certificate or a page
// gave as a name. None of it may end the script, leave its string or reach
// the page as markup.
func TestWriteD3DataKeepsTitlesAsData(t *testing.T) {
	titles := []string{
		`Organization: Example Corp "East"`,
		`Organization: ends with a quote"`,
		`Organization: ends with a backslash\`,
		`Organization: </script><script>alert(1)</script>`,
		`Organization: <img src=x onerror=alert(1)>`,
		"Organization: line separator and a\nnew line",
		`Organization: "; alert(1); //`,
		`Organization: <!-- a comment`,
	}
	var nodes []Node
	for i, title := range titles {
		nodes = append(nodes, Node{ID: i, Type: "Organization", Label: title, Title: title})
	}
	edges := []Edge{
		{From: 0, To: 1, Label: "subsidiary", Title: `"}]}; alert(1); //`},
		{From: 1, To: 2, Label: "subsidiary", Title: `</script><img src=x onerror=alert(1)>`},
		{From: 2, To: 99, Label: "subsidiary", Title: "names a node that is not there"},
		{From: -1, To: 0, Label: "subsidiary", Title: "names a node that is not there"},
	}

	var buf bytes.Buffer
	if err := WriteD3Data(&buf, "n0nce", nodes, edges); err != nil {
		t.Fatal(err)
	}
	page := buf.String()

	// what the browser reads back is what was given
	g := d3Data(t, page)
	if len(g.Nodes) != len(titles) {
		t.Fatalf("%d nodes, want %d", len(g.Nodes), len(titles))
	}
	for i, title := range titles {
		if g.Nodes[i].Label != title {
			t.Errorf("node %d: label %q, want %q", i, g.Nodes[i].Label, title)
		}
	}
	if len(g.Edges) != 2 || g.Edges[0].Label != edges[0].Title || g.Edges[1].Label != edges[1].Title {
		t.Errorf("edges = %+v", g.Edges)
	}

	// the page has its two scripts and no markup a title brought
	if n := strings.Count(page, "</script>"); n != 2 {
		t.Errorf("the page closes %d scripts, want its own 2", n)
	}
	for _, bad := range []string{"<img", "<!-- a comment", "alert(1)</script>", " "} {
		if strings.Contains(page, bad) {
			t.Errorf("the page carries %q as written", bad)
		}
	}
	// a title is shown as text
	if strings.Contains(page, ".html(") || !strings.Contains(page, ".text(closeNode.label)") {
		t.Error("the tooltip does not set a title as text")
	}
}
