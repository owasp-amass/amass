// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"cmp"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// fakeSource is a Source the fake CROWler holds.
type fakeSource struct {
	id     uint64
	url    string
	state  string
	ours   bool
	waited int // times asked after while it waited its turn
	polled int // times asked after since its crawl began
	pages  []map[string]any
	// objects are the Source's web objects, as the API gives them
	objects []map[string]any
}

// fakeCROWler answers as the CROWler's General API does for the routes the
// plugin uses, holding Sources in memory. A Source added becomes completed
// after finishAfter status requests, with the pages of site (or none), or
// ends as endAs when that is set. Its pages can be read however it ended.
type fakeCROWler struct {
	mu         sync.Mutex
	user, pass string
	token      string
	logins     int
	ready      bool
	next       uint64
	sources    map[string]*fakeSource // by URL
	site       map[string][]map[string]any
	// kept are the web objects of a site's Source, by the site's URL; cutAt,
	// when set, is how many bytes of a web objects answer are sent
	kept        map[string][]map[string]any
	cutAt       int
	finishAfter int
	startAfter  int // how many times a Source is asked after while it waits its turn (new)
	endAs       string
	endWith     string // the last error of a Source that ended as an error
	expireOnce  bool   // the next authenticated request is refused once
	removed     []string
	added       []map[string]any
	asked       map[string]int // requests, by route
	down        bool           // the status routes fail
	nullStatus  bool           // status columns as database/sql's nullable text
	old         bool           // lists do not say whether there is more of them
}

func newFakeCROWler() *fakeCROWler {
	return &fakeCROWler{user: "amass", pass: "pw", token: "t1", ready: true, sources: map[string]*fakeSource{},
		site: map[string][]map[string]any{}, kept: map[string][]map[string]any{}, finishAfter: 1,
		asked: map[string]int{}}
}

// pageOfRows returns the rows of a list that a request asks for, as the API
// does: 10 when it names no number.
func pageOfRows(r *http.Request, rows []map[string]any) ([]map[string]any, int, bool) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit = cmp.Or(limit, 10)
	start := min(offset, len(rows))
	end := min(start+limit, len(rows))
	return rows[start:end], limit, end < len(rows)
}

func (f *fakeCROWler) text(s string) any {
	if f.nullStatus {
		return map[string]any{"String": s, "Valid": s != ""}
	}
	return s
}

func (f *fakeCROWler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	answer := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(code int, msg string) {
		answer(code, map[string]any{"error_code": code, "error": msg, "message": msg})
	}
	switch r.URL.Path {
	case pathReady:
		if !f.ready {
			fail(http.StatusServiceUnavailable, "not ready")
			return
		}
		answer(http.StatusOK, map[string]any{"message": "ready"})
		return
	case pathLogin:
		var in struct{ Username, Password string }
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &in)
		if in.Username != f.user || in.Password != f.pass {
			fail(http.StatusUnauthorized, "invalid credentials")
			return
		}
		f.logins++
		f.token = "t" + strconv.Itoa(f.logins)
		answer(http.StatusOK, map[string]any{"access_token": f.token, "token_type": "Bearer", "expires_in": 3600})
		return
	}

	// the web objects of a Source are given to anyone who asks
	if r.URL.Path == pathObjects {
		id, _ := strconv.ParseUint(r.URL.Query().Get("source_id"), 10, 64)
		f.asked[r.URL.Path]++
		items := []map[string]any{}
		for _, s := range f.sources {
			if s.id == id {
				items = append(items, s.objects...)
			}
		}
		items, limit, more := pageOfRows(r, items)
		raw, _ := json.Marshal(map[string]any{"kind": "webobjects_by_source#search",
			"url":     map[string]any{"type": "application/json"},
			"queries": map[string]any{"limit": limit, "has_more": more}, "items": items})
		if f.cutAt > 0 && f.cutAt < len(raw) {
			raw = raw[:f.cutAt]
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
		return
	}

	if f.expireOnce || r.Header.Get("Authorization") != "Bearer "+f.token {
		f.expireOnce = false
		fail(http.StatusUnauthorized, "token refused")
		return
	}
	f.asked[r.URL.Path]++
	switch r.URL.Path {
	case pathAdd:
		var in map[string]any
		raw, _ := io.ReadAll(r.Body)
		if json.Unmarshal(raw, &in) != nil || in["url"] == nil {
			fail(http.StatusBadRequest, "invalid source request")
			return
		}
		f.added = append(f.added, in)
		u, _ := in["url"].(string)
		f.next++
		f.sources[u] = &fakeSource{id: f.next, url: u, state: "new", ours: true, pages: f.site[u],
			objects: f.kept[u]}
		answer(http.StatusCreated, map[string]any{"message": "inserted", "source_id": f.next, "source_uid": "uid"})
	case pathStatus, pathStatuses:
		// both match a URL by what it holds; the second is asked by less
		// than a site, a domain, and so answers for many Sources
		if f.down {
			fail(http.StatusInternalServerError, "the database is away")
			return
		}
		q := r.URL.Query().Get("q")
		items := []map[string]any{}
		for _, s := range f.sources {
			// the API matches a URL by what it holds
			if !strings.Contains(s.url, strings.TrimRight(q, "/")) {
				continue
			}
			if s.state == "new" && s.waited < f.startAfter {
				// not begun: it waits its turn in the CROWler's queue
				s.waited++
			} else if s.state == "new" || s.state == "processing" {
				s.polled++
				s.state = "processing"
				if s.polled >= f.finishAfter && f.finishAfter > 0 {
					s.state = "completed"
					if f.endAs != "" {
						s.state = f.endAs
					}
				}
			}
			custom := map[string]any{}
			if s.ours {
				custom["created_by"] = createdBy
			}
			lastErr := ""
			if s.state == "error" {
				lastErr = cmp.Or(f.endWith, "the browser did not start")
			}
			items = append(items, map[string]any{"source_id": s.id, "url": f.text(s.url), "status": f.text(s.state),
				"last_error": f.text(lastErr), "config": map[string]any{"custom": custom}})
		}
		slices.SortFunc(items, func(a, b map[string]any) int {
			return cmp.Compare(a["source_id"].(uint64), b["source_id"].(uint64))
		})
		items, limit, more := pageOfRows(r, items)
		out := map[string]any{"message": "status", "items": items, "limit": limit, "has_more": more}
		if f.old {
			delete(out, "has_more")
		}
		answer(http.StatusOK, out)
	case pathPages:
		id, _ := strconv.ParseUint(r.URL.Query().Get("source_id"), 10, 64)
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		for _, s := range f.sources {
			if s.id != id {
				continue
			}
			end := min(offset+limit, len(s.pages))
			items := []map[string]any{}
			if offset < len(s.pages) {
				items = s.pages[offset:end]
			}
			answer(http.StatusOK, map[string]any{"source_id": id, "items": items,
				"pagination": map[string]any{"limit": limit, "offset": offset, "count": len(items),
					"has_more": end < len(s.pages)}})
			return
		}
		fail(http.StatusNotFound, "no such source")
	case pathRemove:
		q := r.URL.Query().Get("q")
		if _, ok := f.sources[q]; !ok {
			fail(http.StatusInternalServerError, "sql: no rows in result set")
			return
		}
		delete(f.sources, q)
		f.removed = append(f.removed, q)
		answer(http.StatusOK, map[string]any{"message": "Success"})
	default:
		fail(http.StatusNotFound, "no such route")
	}
}

// page is a page as the API's source pages give one.
func fakePage(u, title string, links ...string) map[string]any {
	return map[string]any{"page_url": u, "title": title, "detected_type": "text/html", "links": links,
		"technologies": []any{}}
}

// fakeAnswer is an entry of the browser's network log as the CROWler keeps
// one: the answer of kind ("Document", "Script") the browser got for u. Like
// every number the CROWler stores in a web object's details, the status is
// written as text.
func fakeAnswer(kind, u string, status int, headers map[string]string) map[string]any {
	return map[string]any{"webview": "w", "message": map[string]any{"method": responseReceived,
		"params": map[string]any{"type": kind, "timestamp": 1.5, "response": map[string]any{"url": u,
			"status": strconv.Itoa(status), "statusText": "", "mimeType": "text/html", "headers": headers}}}}
}

// fakeLibrary is a detection as the CROWler stores one for a rule that
// reads a library's version with the amass_library_version plugin.
func fakeLibrary(version, readFrom string) map[string]any {
	return map[string]any{"entity_type": "", "entity_name": "", "confidence": "10", "matched_patterns": []string{
		"amass_library_version"}, "plugin_result": map[string]any{"version": version, "read_from": readFrom}}
}

// detecting returns the web object with what the detection rules found in
// its page, by each rule's object name.
func detecting(object map[string]any, found map[string]any) map[string]any {
	object["details"].(map[string]any)["detected_tech"] = found
	return object
}

// fakeObject is a web object as the API gives one: a page's URL and HTML, the
// links the CROWler found in it and the browser's network log.
func fakeObject(page, html string, links []string, log ...map[string]any) map[string]any {
	if log == nil {
		log = []map[string]any{}
	}
	return map[string]any{"source_uid": "uid", "page_url": page, "link": "db", "type": "text/html", "hash": "h", "content": "",
		"html": html, "details": map[string]any{"links": links, "detected_tech": map[string]any{},
			"performance": map[string]any{"page_load": "0.5", "log_entries": log}}}
}

// unanswered returns the web object as the CROWler keeps one of a page its
// browser got no answer for: the page is the browser's own error page, and
// the outcome says so, by a failure when it is known.
func unanswered(object map[string]any, failure string) map[string]any {
	out := map[string]any{"requested_url": object["page_url"], "http_status_known": false}
	if failure != "" {
		out["transport_failure"], out["evidence"] = failure, "performance_log_url_only"
	} else {
		out["evidence"] = noDocument
	}
	object["details"].(map[string]any)["document_outcome"] = out
	return object
}
