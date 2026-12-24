// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/owasp-amass/amass/v5/internal/viz"
)

// Bounds of an export of the explorer's window.
const (
	maxExportBytes = 32 << 20
	maxExportNodes = 20000
	maxExportEdges = 100000
)

// exportRequest is what the explorer shows, sent to be written as a file.
type exportRequest struct {
	Format string `json:"format"`
	Nodes  []struct {
		ID    string `json:"id"`
		Type  string `json:"type"`
		Label string `json:"label"`
		Ring  string `json:"ring,omitempty"`
		Layer string `json:"layer,omitempty"`
		Party string `json:"party,omitempty"`
		Owner string `json:"owner,omitempty"`
		Score int    `json:"score,omitempty"`
	} `json:"nodes"`
	Edges []struct {
		From  string `json:"from"`
		To    string `json:"to"`
		Label string `json:"label"`
		// Kind names the signal a correlation line stands for.
		Kind string `json:"kind,omitempty"`
	} `json:"edges"`
}

// serveExport writes what the explorer shows as a file for another tool:
// graph JSON, Cytoscape JSON, GraphML, Graphviz DOT or GEXF, the formats
// a drawing link serves.
func (v *VizLinks) serveExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeExploreError(w, http.StatusMethodNotAllowed, errors.New("an export is posted"))
		return
	}

	var req exportRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxExportBytes)).Decode(&req); err != nil {
		writeExploreError(w, http.StatusBadRequest, fmt.Errorf("the export could not be read: %w", err))
		return
	}
	download, ok := vizDownloads["."+strings.ToLower(req.Format)]
	switch {
	case !ok:
		writeExploreError(w, http.StatusBadRequest, errors.New("format is json, cyjs, graphml, dot or gexf"))
		return
	case len(req.Nodes) > maxExportNodes || len(req.Edges) > maxExportEdges:
		writeExploreError(w, http.StatusBadRequest, errors.New("the export is larger than the explorer draws"))
		return
	}

	index := make(map[string]int, len(req.Nodes))
	nodes := make([]viz.Node, 0, len(req.Nodes))
	for _, n := range req.Nodes {
		if _, dup := index[n.ID]; dup || n.ID == "" {
			continue
		}
		title := n.Type + ": " + n.Label
		if n.Owner != "" {
			title += " — belongs to " + n.Owner
		}
		if n.Party != "" {
			title += " — hosted by " + n.Party
		}
		index[n.ID] = len(nodes)
		nodes = append(nodes, viz.Node{ID: len(nodes), Type: n.Type, Label: n.Label, Title: title, Ring: n.Ring,
			Layer: n.Layer, Group: n.Party, Score: n.Score})
	}
	edges := make([]viz.Edge, 0, len(req.Edges))
	for _, e := range req.Edges {
		from, okf := index[e.From]
		to, okt := index[e.To]
		if okf && okt {
			edges = append(edges, viz.Edge{From: from, To: to, Label: e.Label, Title: e.Label, Kind: e.Kind})
		}
	}

	w.Header().Set("Content-Type", download.contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.Replace(download.file, "amass-graph",
		"amass-explorer", 1)+`"`)
	_ = download.write(w, nodes, edges)
}
