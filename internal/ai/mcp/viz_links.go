// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v6/internal/ai"
	"github.com/owasp-amass/amass/v6/internal/review"
	"github.com/owasp-amass/amass/v6/internal/viz"
)

// vizDownload is a file the explorer exports, by its suffix.
type vizDownload struct {
	contentType string
	file        string
	write       func(io.Writer, []viz.Node, []viz.Edge) error
}

var vizDownloads = map[string]vizDownload{
	".json":    {"application/json", "amass-graph.json", viz.WriteJSON},
	".cyjs":    {"application/json", "amass-graph.cyjs", viz.WriteCytoscape},
	".graphml": {"application/graphml+xml", "amass-graph.graphml", viz.WriteGraphML},
	".dot":     {"text/vnd.graphviz; charset=utf-8", "amass-graph.dot", viz.WriteDOT},
	".gexf":    {"application/gexf+xml", "amass-graph.gexf", viz.WriteGEXFData},
}

// VizLinks serves interactive drawings of a subject at unguessable local
// links, so an assistant can hand the user a graph to explore in a browser,
// in 2D or 3D, or to open in Gephi, Cytoscape, yEd or Graphviz.
type VizLinks struct {
	BaseURL string
	Runner  ai.ToolRunner
	// Journal is the review journal, whose scope expansions the
	// correlation view draws; without one it draws what the related-domains
	// lens finds.
	Journal *review.Journal
	Now     func() time.Time
	// Operator decides the proposals a user confirms in the explorer, for
	// links drawn through the operator's connection; nil in read-only mode.
	Operator *Operator
	// Screenshots returns the folder holding the images a browser took of
	// crawled pages (options.crowler.images), which the explorer shows
	// with a page's details. It is asked for every page shown, so a folder
	// named while the server runs is read; nil when none can be named.
	Screenshots func() string

	mu    sync.Mutex
	links map[string]vizLink
	// tools are what the web interface's pages may call, by whether the
	// link is the operator's (setTools)
	tools map[bool]map[string]capability
	// configFile is the configuration in use, whose folder holds the saved
	// ones the Settings page shows (setConfigFile)
	configFile string
	// roots are the targets the Dashboard looked up (targetRoot)
	roots map[string]webRootOf
	// findings are those read last of each subject, by its ID
	// (keepFindings)
	findings map[string]foundAt
	// read is what the lenses of recent requests read (reading)
	read webReading
}

type vizLink struct {
	subject string
	view    string
	expires time.Time
	// drawing is what the visualize call drew, which the link serves as
	// files by suffix (.json, .cyjs, .graphml, .dot, .gexf); nil for a link
	// that only opens the explorer
	drawing *drawing
	// review is set for a link drawn through the operator's connection,
	// whose explorer may decide proposals (serveDecide)
	review bool
}

func (v *VizLinks) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}

	return time.Now()
}

// graphPath is where a link serves the explorer, which the web interface at
// the link itself shows as its Graph page: /viz/<link>/graph.
const graphPath = "/graph"

// New issues a link that opens the web interface at a subject.
func (v *VizLinks) New(subject, view string) (string, error) {
	return v.NewDrawing(subject, view, nil)
}

// NewDrawing issues a link that opens the explorer at a subject and serves
// a drawing of it as files.
func (v *VizLinks) NewDrawing(subject, view string, d *drawing) (string, error) {
	return v.newLink(subject, view, d, false)
}

// newLink issues a link; review lets its explorer decide proposals, for a
// link drawn through the operator's connection.
func (v *VizLinks) newLink(subject, view string, d *drawing, review bool) (string, error) {
	id := newSessionID()
	if id == "" || v.BaseURL == "" {
		return "", errors.New("links are not available")
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.links == nil {
		v.links = map[string]vizLink{}
	}
	for k, l := range v.links {
		if v.now().After(l.expires) {
			delete(v.links, k)
		}
	}
	if len(v.links) >= maxVizLinks {
		return "", errors.New("too many open drawing links; wait for them to expire")
	}

	v.links[id] = vizLink{subject: subject, view: view, expires: v.now().Add(vizLinkTTL), drawing: d, review: review}
	return strings.TrimSuffix(v.BaseURL, "/") + vizLinkPrefix + id, nil
}

// ServeHTTP renders a link: the web interface, whose Graph page starts at the
// link's subject, with its files (/static/) and requests (/api/); or the drawing the
// visualize call made, as a file by its suffix (.json, .cyjs, .graphml,
// .dot, .gexf).
func (v *VizLinks) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// only an export, a drawing's relations, a decision, an owner lookup, a
	// tool call and a change of a configuration, from a page on this origin,
	// are posted
	posted := r.Method == http.MethodPost && slices.ContainsFunc([]string{"export", "links", "decide", "train",
		"classify_names", "lookup", "tool", "config_edit", "config_save", "deliver", "key_remove"}, func(request string) bool { return strings.HasSuffix(r.URL.Path, exploreAPIPath+request) })
	if (r.Method != http.MethodGet && !posted) || !validOrigin(r) {
		http.Error(w, "not allowed", http.StatusForbidden)
		return
	}

	id := strings.TrimPrefix(r.URL.Path, vizLinkPrefix)
	if link, request, ok := strings.Cut(id, exploreAPIPath); ok {
		v.mu.Lock()
		l, found := v.links[link]
		v.mu.Unlock()
		if !found || v.now().After(l.expires) {
			http.Error(w, "this drawing link has expired; ask your assistant for a new one", http.StatusNotFound)
			return
		}
		v.serveExplore(w, r, l, request)
		return
	}
	if link, name, ok := strings.Cut(id, explorerStaticPath); ok {
		v.mu.Lock()
		_, found := v.links[link]
		v.mu.Unlock()
		data, ctype, known := viz.ExplorerFile(name)
		if !found || !known {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ctype)
		_, _ = w.Write(data)
		return
	}
	id, explorer := strings.CutSuffix(id, graphPath)
	// a link opens a page, or serves its drawing as a file by suffix
	ext := path.Ext(id)
	download, isFile := vizDownloads[ext]
	if ext != "" && !isFile {
		http.Error(w, "no such drawing format", http.StatusNotFound)
		return
	}
	id = strings.TrimSuffix(id, ext)
	if page := r.URL.Query().Get("view"); page != "" && page != ViewExplore {
		http.Error(w, "a link opens the explorer", http.StatusBadRequest)
		return
	}
	v.mu.Lock()
	l, ok := v.links[id]
	v.mu.Unlock()
	if !ok || v.now().After(l.expires) {
		http.Error(w, "this link has expired; ask your assistant for a new one", http.StatusNotFound)
		return
	}
	if isFile {
		if l.drawing == nil {
			http.Error(w, "this link has no drawing; export files from the explorer's panel", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", download.contentType)
		w.Header().Set("Content-Disposition", `attachment; filename="`+download.file+`"`)
		_ = download.write(w, l.drawing.nodes, l.drawing.edges)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", viz.PagePolicy())
	if explorer {
		_ = viz.WriteExplorer(w, vizLinkPrefix+id)
		return
	}
	_ = viz.WriteApp(w, vizLinkPrefix+id)
}
