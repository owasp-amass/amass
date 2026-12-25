// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

//go:build browser

package viz

// The explorer's browser tests open the page in a headless Chrome and use it
// as a person does: they click, type and read what the page shows. The
// page's own files are served as they are embedded, under the
// Content-Security-Policy the server sends, and nothing else runs: the world
// below answers the page's /api/ requests from a small made-up graph and
// records each request, so a test can change one answer and check what the
// page asked for or posted. A test fails on any console error, uncaught error
// or request the policy refuses, besides what it checks itself.
//
// They run with the browser build tag, and need Chrome or Chromium:
//
//	go test -tags browser ./internal/viz/
//
// AMASS_TEST_CHROME names the browser when it is not where chromedp looks.

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// obj is a JSON object of the page's API, as the server writes it.
type obj = map[string]any

// call is one API request the page made.
type call struct {
	Request     string
	Method      string
	ContentType string
	Query       url.Values
	Body        any
}

// reply is an answer with its status; any other answer is sent with 200.
type reply struct {
	Status int
	JSON   any
}

// answerFunc answers a request; it may block, as a slow server does.
type answerFunc func(c *call, w *world) any

type edge struct{ ID, From, Label, To string }

// world is the graph the canned answers are read from.
type world struct {
	mu    sync.Mutex
	order []string
	nodes map[string]obj
	edges []edge
	// owners and hosting by asset ID; registrant groups of organizations
	// that operate networks, by ID
	owners  map[string]obj
	hosting map[string]obj
	groups  map[string]obj
	// where the sources place IP addresses, by ID
	whereabouts map[string]obj
	// the images a browser took of crawled pages, by the page's ID
	screenshots map[string][]byte
	// what crawled pages declare, and the pages naming an organization, by ID
	declared map[string]obj
	review   obj
	// proposals awaiting a decision
	proposals []obj
	// together are those of them asked in one card
	together []obj
	// answers a test sets for one request, by name: a value, a reply or an
	// answerFunc
	answers map[string]any
	calls   []*call
	start   string
}

func newWorld() *world {
	w := &world{nodes: map[string]obj{}, owners: map[string]obj{}, hosting: map[string]obj{},
		groups: map[string]obj{}, whereabouts: map[string]obj{}, screenshots: map[string][]byte{},
		declared: map[string]obj{},
		answers:  map[string]any{}, review: obj{"can_decide": true, "can_look_up": true}}
	for _, n := range [][3]string{
		{"d1", "FQDN", "acme.example"},
		{"d2", "FQDN", "www.acme.example"},
		{"ip1", "IPAddress", "198.51.100.7"},
		{"nb1", "Netblock", "198.51.100.0/24"},
		{"org1", "Organization", "Acme Example"},
		{"org2", "Organization", "Example Vendor"},
	} {
		w.setNode(n[0], n[1], n[2])
	}
	w.edge("e1", "d1", "node", "d2")
	w.edge("e2", "d2", "dns_record", "ip1")
	w.edge("e3", "nb1", "contains", "ip1")
	w.start = "d1"
	w.own("d1", "org1")
	w.own("d2", "org1")
	missing := obj{"missing": "The registration of 198.51.100.0/24 has not been looked up yet.",
		"lookup": obj{"kind": "netblock", "value": "198.51.100.0/24", "asset_id": "nb1"}}
	w.hosting["nb1"] = missing
	w.hosting["ip1"] = missing
	return w
}

// setNode adds an asset, or changes one, keeping the order assets were
// added in.
func (w *world) setNode(id, typ, label string) obj {
	if _, ok := w.nodes[id]; !ok {
		w.order = append(w.order, id)
	}
	n := obj{"id": id, "type": typ, "label": label}
	w.nodes[id] = n
	return n
}

func (w *world) node(id string) obj { return w.nodes[id] }

func (w *world) edge(id, from, label, to string) {
	w.edges = append(w.edges, edge{ID: id, From: from, Label: label, To: to})
}

func (w *world) edgeObj(e edge) obj {
	return obj{"id": e.ID, "from": e.From, "to": e.To, "label": e.Label}
}

func (w *world) org(id string) obj {
	n := w.nodes[id]
	return obj{"id": id, "type": "Organization", "key": n["label"], "content": obj{"name": n["label"]}}
}

func (w *world) own(id, orgID string) {
	n := w.nodes[id]
	w.owners[id] = obj{"owners": []any{obj{"org": w.org(orgID),
		"path": []any{obj{"from": n["label"], "label": "registration", "to": "a registration record"}}}}}
	delete(w.hosting, id)
}

func (w *world) ownership(id string) obj {
	if n, ok := w.nodes[id]; ok && n["type"] == "Organization" {
		return obj{"self": true}
	}
	if o, ok := w.owners[id]; ok {
		return o
	}
	return obj{"owners": []any{}}
}

func (w *world) detail(id string) obj {
	n, ok := w.nodes[id]
	if !ok {
		return nil
	}
	type key struct{ dir, label string }
	var keys []key
	counts := map[key]int{}
	for _, e := range w.edges {
		for _, k := range []key{{"out", e.Label}, {"in", e.Label}} {
			if (k.dir == "out" && e.From == id) || (k.dir == "in" && e.To == id) {
				if counts[k] == 0 {
					keys = append(keys, k)
				}
				counts[k]++
			}
		}
	}
	rels := []any{}
	for _, k := range keys {
		rels = append(rels, obj{"direction": k.dir, "label": k.label, "count": counts[k]})
	}
	hosting := w.hosting[id]
	if hosting == nil {
		hosting = obj{}
	}
	var props any
	if p, ok := n["properties"]; ok {
		props = p
	}
	d := obj{"asset": n, "properties": props, "evidence": []any{}, "sources": []any{"DNS"},
		"relations": rels, "ownership": w.ownership(id), "hosting": hosting}
	if g, ok := w.groups[id]; ok {
		d["registrant_group"] = g
	}
	if wh, ok := w.whereabouts[id]; ok {
		d["whereabouts"] = wh
	}
	if dec, ok := w.declared[id]; ok {
		d["declared"] = dec
	}
	if _, ok := w.screenshots[id]; ok {
		d["screenshot"] = obj{"file": "s1-" + strings.Repeat("ab", 32) + ".png", "taken": "2026-12-20T15:04:05Z"}
	}
	return d
}

func (w *world) neighbors(q url.Values) obj {
	id := q.Get("id")
	types := splitList(q.Get("types"))
	labels := splitList(q.Get("labels"))
	byType, byLabel := obj{}, obj{}
	nodes, edges := []any{}, []any{}
	for _, e := range w.edges {
		if e.From != id && e.To != id {
			continue
		}
		if len(labels) > 0 && !slices.Contains(labels, e.Label) {
			continue
		}
		otherID, dir := e.To, "out:"
		if e.From != id {
			otherID, dir = e.From, "in:"
		}
		other := w.nodes[otherID]
		t := other["type"].(string)
		byType[t] = num(byType[t]) + 1
		byLabel[dir+e.Label] = num(byLabel[dir+e.Label]) + 1
		if len(types) > 0 && !slices.Contains(types, t) {
			continue
		}
		nodes = append(nodes, other)
		edges = append(edges, w.edgeObj(e))
	}
	total := len(nodes)
	if limit := atoi(q.Get("limit")); limit > 0 && limit < len(nodes) {
		nodes, edges = nodes[:limit], edges[:limit]
	}
	return obj{"focus": w.nodes[id], "nodes": nodes, "edges": edges, "total": total, "by_type": byType,
		"by_label": byLabel}
}

func (w *world) summary() obj {
	types, typeOrder := map[string]int{}, []string{}
	for _, id := range w.order {
		t := w.nodes[id]["type"].(string)
		if types[t] == 0 {
			typeOrder = append(typeOrder, t)
		}
		types[t]++
	}
	labels, labelOrder := map[string]int{}, []string{}
	for _, e := range w.edges {
		if labels[e.Label] == 0 {
			labelOrder = append(labelOrder, e.Label)
		}
		labels[e.Label]++
	}
	assets, relations := []any{}, []any{}
	for _, t := range typeOrder {
		assets = append(assets, obj{"type": t, "count": types[t]})
	}
	for _, l := range labelOrder {
		relations = append(relations, obj{"label": l, "count": labels[l]})
	}
	return obj{"assets": assets, "relations": relations, "total_assets": len(w.nodes),
		"total_relations": len(w.edges), "exact": true, "colors": obj{}}
}

// evidence draws the paths and the world's relations among their assets.
func (w *world) evidence(root, paths string) obj {
	lit, nodes, drawn := []any{}, []any{w.nodes[root]}, map[string]bool{root: true}
	for _, id := range strings.FieldsFunc(paths, func(r rune) bool { return r == ',' || r == '~' }) {
		lit = append(lit, id)
		if !drawn[id] {
			drawn[id] = true
			nodes = append(nodes, w.nodes[id])
		}
	}
	edges := []any{}
	for _, e := range w.edges {
		if drawn[e.From] && drawn[e.To] {
			edges = append(edges, w.edgeObj(e))
		}
	}
	return obj{"nodes": nodes, "edges": edges, "lit": lit}
}

// links are the relations that join two drawn assets, one of them new.
func (w *world) links(c *call) obj {
	body, _ := c.Body.(obj)
	drawn, _ := body["ids"].([]any)
	fresh, _ := body["new"].([]any)
	edges := []any{}
	for _, e := range w.edges {
		if slices.Contains(drawn, any(e.From)) && slices.Contains(drawn, any(e.To)) &&
			(len(fresh) == 0 || slices.Contains(fresh, any(e.From)) || slices.Contains(fresh, any(e.To))) {
			edges = append(edges, w.edgeObj(e))
		}
	}
	return obj{"edges": edges}
}

// answer is the status and JSON of one API request.
func (w *world) answer(c *call) (int, any) {
	if set, ok := w.answers[c.Request]; ok {
		v := set
		if f, ok := set.(answerFunc); ok {
			// the world is not locked while an answer waits
			w.mu.Unlock()
			v = f(c, w)
			w.mu.Lock()
		}
		if r, ok := v.(reply); ok {
			return r.Status, r.JSON
		}
		return 200, v
	}

	q := c.Query
	switch c.Request {
	case "summary":
		return 200, w.summary()
	case "start":
		return 200, w.nodes[w.start]
	case "review":
		return 200, w.review
	case "dashboard":
		return 200, obj{"access": obj{"operator": true, "expires": "2126-12-24T00:00:00Z"}, "pending": len(w.proposals),
			"running": []any{}, "targets": []any{}, "watches": 0, "newest": []any{}}
	case "neighbors":
		return 200, w.neighbors(q)
	case "links":
		return 200, w.links(c)
	case "asset":
		if d := w.detail(q.Get("id")); d != nil {
			return 200, d
		}
		return 404, obj{"error": "no such asset"}
	case "owners":
		out := obj{}
		for _, id := range splitList(q.Get("ids")) {
			out[id] = w.ownership(id)
		}
		return 200, out
	case "named":
		for _, id := range w.order {
			if strings.EqualFold(w.nodes[id]["label"].(string), q.Get("name")) {
				return 200, w.nodes[id]
			}
		}
		return 400, obj{"error": "nothing stored is named that"}
	case "asset_findings":
		return 200, obj{"read": false, "findings": []any{}}
	case "evidence":
		return 200, w.evidence(q.Get("root"), q.Get("paths"))
	case "search":
		text := strings.ToLower(q.Get("q"))
		hits := []any{}
		for _, id := range w.order {
			n := w.nodes[id]
			if strings.Contains(strings.ToLower(n["label"].(string)), text) {
				hits = append(hits, obj{"id": id, "type": n["type"], "label": n["label"], "field": "name"})
			}
		}
		return 200, hits
	case "proposals":
		kinds := obj{}
		for _, p := range w.proposals {
			k := p["kind"].(string)
			kinds[k] = num(kinds[k]) + 1
		}
		list := w.proposals
		if list == nil {
			list = []obj{}
		}
		return 200, obj{"proposals": list, "together": w.together, "kinds": kinds, "total": len(w.proposals)}
	case "proposal":
		for _, p := range w.proposals {
			if p["id"] == q.Get("id") {
				return 200, obj{"id": p["id"], "status": "proposed", "text": p["id"].(string) +
					"  PROPOSED\n  evidence: made up", "plain": obj{
					"means":    "Amass found signs that 198.51.100.0/24 belongs to Acme Example.",
					"strength": obj{"word": "weak", "score": 50},
					"clues": []any{obj{"strength": "supporting", "doubt": "An internet provider keeps these records for many customers.",
						"says": "The account that keeps the routing records of Acme Example's network also keeps those of 198.51.100.0/24."}},
					"advice": obj{"model": "example-model", "says": "would reject this", "confidence": 70,
						"reason": "Nothing else ties the network to Acme Example."},
					"notes":   []any{"Approving also ties 1 more asset to Acme Example: 198.51.100.7."},
					"approve": "198.51.100.0/24 will be recorded as belonging to Acme Example. You can take it back later.",
					"reject":  "Nothing will be recorded, and Amass will not ask about it again."},
					"assets": []any{obj{"id": "nb1", "type": "Netblock", "label": "198.51.100.0/24",
						"missing": "The registration of 198.51.100.0/24 has not been looked up yet.",
						"hosts":   []any{"Example Vendor"}, "sources": []any{"RDAP", "DNS"},
						"linked": []any{obj{"id": "ip1", "type": "IPAddress", "label": "198.51.100.7"}}}}}
			}
		}
		return 404, obj{"error": "no such proposal"}
	case "relation":
		for _, e := range w.edges {
			if e.ID == q.Get("id") {
				return 200, obj{"relation": obj{"id": e.ID, "label": e.Label, "type": "SimpleRelation"},
					"from": w.nodes[e.From], "to": w.nodes[e.To], "properties": nil, "evidence": []any{},
					"sources": []any{"DNS"}}
			}
		}
		return 404, obj{"error": "no such relation"}
	}
	return 404, obj{"error": "the test harness has no answer for " + c.Request}
}

// called returns the requests of one kind the page made.
func (w *world) called(request string) []*call {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []*call
	for _, c := range w.calls {
		if c.Request == request {
			out = append(out, c)
		}
	}
	return out
}

// allCalls returns every request the page made.
func (w *world) allCalls() []*call {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.calls)
}

// set sets an answer under the world's lock, for a page that is open.
func (w *world) set(request string, answer any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.answers[request] = answer
}

// change runs fn under the world's lock, for a page that is open.
func (w *world) change(fn func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fn()
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func num(v any) int {
	n, _ := v.(int)
	return n
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// jsonOf is a value as the page would read it, for comparing a body.
func jsonOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
