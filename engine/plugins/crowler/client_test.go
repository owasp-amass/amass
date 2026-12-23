// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func fakeAPI(t *testing.T) (*fakeCROWler, *Client) {
	t.Helper()
	f := newFakeCROWler()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, NewClient(srv.URL+"/", f.user, f.pass, srv.Client())
}

// A site is handed over as a Source that stays on its host and keeps to
// robots.txt, marked as Amass's; its status and pages are read as the
// account, and it is removed by its URL.
func TestClientHandsASiteOverAndReadsItBack(t *testing.T) {
	ctx := context.Background()
	for _, nullable := range []bool{false, true} {
		f, c := fakeAPI(t)
		f.nullStatus = nullable
		site := "https://www.example.com/"
		f.site[site] = []map[string]any{fakePage(site, "Home", site+"about", "https://shop.example.com/"),
			fakePage(site+"about", "About")}

		if err := c.Ready(ctx); err != nil {
			t.Fatalf("ready: %v", err)
		}
		id, err := c.Add(ctx, site, "OWASP Amass: www.example.com")
		if err != nil || id == 0 {
			t.Fatalf("add: %d, %v", id, err)
		}
		sent := f.added[0]
		cfg, _ := sent["config"].(map[string]any)
		cc, _ := cfg["crawling_config"].(map[string]any)
		custom, _ := cfg["custom"].(map[string]any)
		if sent["restricted"] != float64(1) || cc["site"] != site || cc["check_for_robots"] != true ||
			cc["enforce_final_url_scope"] != true || cc["source_type"] != "website" ||
			custom["created_by"] != createdBy || cfg["format_version"] != "1.0.0" {
			t.Errorf("the source sent: %v", sent)
		}

		srcs, err := c.Sources(ctx, site)
		if err != nil || len(srcs) != 1 || srcs[0].ID != id || !srcs[0].Ours || !srcs[0].Done() || srcs[0].Failed() ||
			!SameSite(srcs[0].URL, "HTTPS://WWW.example.com") {
			t.Fatalf("nullable %v: sources %+v, %v", nullable, srcs, err)
		}
		pages, more, err := c.Pages(ctx, id, 0)
		if err != nil || more || len(pages) != 2 || pages[0].Title != "Home" || pages[0].Type != "text/html" ||
			len(pages[0].Links) != 2 {
			t.Fatalf("pages %+v, more %v, %v", pages, more, err)
		}
		if err := c.Remove(ctx, site); err != nil || len(f.removed) != 1 {
			t.Fatalf("remove: %v, %v", err, f.removed)
		}
		if f.logins != 1 {
			t.Errorf("signed in %d times for one token", f.logins)
		}
	}
}

// A token the CROWler refuses is replaced by signing in again, once; an
// account it refuses is said so, without the password.
func TestClientSignsInAgainAndReportsARefusedAccount(t *testing.T) {
	ctx := context.Background()
	f, c := fakeAPI(t)
	if err := c.Ready(ctx); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.expireOnce = true
	f.mu.Unlock()
	if _, err := c.Sources(ctx, "https://www.example.com/"); err != nil {
		t.Fatalf("after a refused token: %v", err)
	}
	if f.logins != 2 {
		t.Errorf("signed in %d times, want 2", f.logins)
	}

	f2 := newFakeCROWler()
	srv := httptest.NewServer(f2)
	defer srv.Close()
	bad := NewClient(srv.URL, "amass", "wrong-secret", srv.Client())
	err := bad.Ready(ctx)
	if err == nil || !strings.Contains(err.Error(), "refused the account") || strings.Contains(err.Error(), "wrong-secret") {
		t.Errorf("a refused account: %v", err)
	}

	f2.mu.Lock()
	f2.ready = false
	f2.mu.Unlock()
	if err := NewClient(srv.URL, f2.user, f2.pass, srv.Client()).Ready(ctx); err == nil ||
		!strings.Contains(err.Error(), "not ready") {
		t.Errorf("a CROWler that is not ready: %v", err)
	}
}

// Sources that are waited for are asked after together: one request a round
// for all under one domain, however many they are. Each watcher is told how
// its own Source stands, that it is gone, or that the round failed, and the
// rounds end when nobody is left to tell.
func TestClientWatchesSourcesTogether(t *testing.T) {
	old := pollEvery
	pollEvery = 2 * time.Millisecond
	t.Cleanup(func() { pollEvery = old })
	f, c := fakeAPI(t)
	f.mu.Lock()
	f.finishAfter = 0 // no crawl finishes
	f.mu.Unlock()
	ctx := context.Background()

	sites := []string{"https://www.example.com/", "https://app.example.com/", "https://shop.example.com/",
		"https://www.example.net/"}
	news := make([]<-chan Report, len(sites))
	stops := make([]func(), len(sites))
	ids := make([]uint64, len(sites))
	for i, s := range sites {
		id, err := c.Add(ctx, s, "x")
		if err != nil {
			t.Fatal(err)
		}
		under := "example.com"
		if strings.Contains(s, "example.net") {
			under = "example.net"
		}
		ids[i] = id
		news[i], stops[i] = c.Watch(id, under)
	}
	next := func(i int) Report {
		t.Helper()
		select {
		case r := <-news[i]:
			return r
		case <-time.After(5 * time.Second):
			t.Fatalf("no report on %s", sites[i])
			return Report{}
		}
	}
	for i := range sites {
		if r := next(i); r.Err != nil || r.Gone || r.Source.ID != ids[i] || r.Source.URL != sites[i] {
			t.Errorf("%s: report %+v", sites[i], r)
		}
	}
	asked := func(path string) int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.asked[path]
	}
	// requests to the many-Sources route, and rounds: a Source is asked
	// after once a round
	count := func() (requests, rounds int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.asked[pathStatuses], f.sources[sites[0]].polled
	}
	// a round is one request for each domain, not one for each site: let
	// six rounds pass and count. The rounds are counted by how often the
	// first site was asked after, not by the reports read here: a report
	// may be of a round from before the count began.
	requests, rounds := count()
	r2, n2 := requests, rounds
	for deadline := time.Now().Add(5 * time.Second); n2-rounds < 6 && time.Now().Before(deadline); {
		next(0)
		r2, n2 = count()
	}
	requests, rounds = r2-requests, n2-rounds
	// two domains, so two requests a round. The count is taken while rounds
	// go on, and a round asks its domains in no fixed order, so the round
	// under way at each end of the count may add or lack one request: two
	// either way. One request a site would be four a round.
	if n := asked(pathStatus); n != 0 || rounds < 6 || requests < 2*rounds-2 || requests > 2*rounds+2 {
		t.Errorf("%d requests to the one-site route, and %d requests in %d rounds for four sites of two domains",
			n, requests, rounds)
	}

	// a Source the CROWler no longer holds, and a round that fails
	if err := c.Remove(ctx, sites[1]); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); !next(1).Gone; {
		if time.Now().After(deadline) {
			t.Fatal("never told that the Source is gone")
		}
	}
	f.mu.Lock()
	f.down = true
	f.mu.Unlock()
	for deadline := time.Now().Add(5 * time.Second); next(3).Err == nil; {
		if time.Now().After(deadline) {
			t.Fatal("never told that the round failed")
		}
	}

	// with nobody left to tell, nothing more is asked
	for _, stop := range stops {
		stop()
	}
	time.Sleep(10 * pollEvery)
	quiet := asked(pathStatuses)
	time.Sleep(20 * pollEvery)
	if n := asked(pathStatuses); n != quiet {
		t.Errorf("%d more requests with nobody watching", n-quiet)
	}
	// and a new watcher starts the rounds again
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	again, stop := c.Watch(ids[0], "example.com")
	defer stop()
	select {
	case r := <-again:
		if r.Err != nil || r.Source.ID != ids[0] {
			t.Errorf("report %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no report after watching again")
	}
}

// What the CROWler's detection rules found in a page is read with its web
// object: a detection with a version read from the page is a library. Any
// other detection, and one of another shape, is not, and the second is
// named.
func TestClientReadsDetectedLibraries(t *testing.T) {
	f, c := fakeAPI(t)
	ctx := context.Background()
	const site = "https://www.example.com/"
	id, err := c.Add(ctx, site, "x")
	if err != nil {
		t.Fatal(err)
	}
	f.sources[site].objects = []map[string]any{
		detecting(fakeObject(site, "<title>Home</title>", nil), map[string]any{
			"jquery":    fakeLibrary("3.6.0", "jQuery.fn.jquery"),
			"bootstrap": fakeLibrary("4.6.2", "jQuery.fn.tooltip.Constructor.VERSION"),
			// a rule that matched a header: no version read from the page
			"nginx": map[string]any{"entity_type": "", "entity_name": "", "confidence": "5",
				"matched_patterns": []string{"server"}, "plugin_result": map[string]any{}},
			// a plugin of another kind
			"other": map[string]any{"confidence": "10", "plugin_result": map[string]any{"version": "1.0"}},
		}),
		detecting(fakeObject(site+"about", "<title>About</title>", nil), map[string]any{
			"angularjs": fakeLibrary("1.8.3", "angular.version.full"), "odd": "not a detection"}),
		detecting(fakeObject(site, "<title>Old</title>", nil), nil),
		detecting(fakeObject(site+"odd", "<title>Odd</title>", nil), map[string]any{}),
	}
	f.sources[site].objects[3]["details"].(map[string]any)["detected_tech"] = []string{"a list"}

	var got []Object
	if _, err := c.Objects(ctx, id, t.TempDir(), func(o Object) error {
		got = append(got, o)
		return nil
	}); err != nil || len(got) != 4 {
		t.Fatalf("%d objects, %v", len(got), err)
	}
	if want := []Detected{{"bootstrap", "4.6.2"}, {"jquery", "3.6.0"}}; !slices.Equal(got[0].Libraries, want) ||
		got[0].Odd != "" {
		t.Errorf("libraries = %v (odd %q), want %v", got[0].Libraries, got[0].Odd, want)
	}
	if want := []Detected{{"angularjs", "1.8.3"}}; !slices.Equal(got[1].Libraries, want) ||
		got[1].Odd != "details.detected_tech.odd is not a detection" {
		t.Errorf("libraries = %v, odd %q", got[1].Libraries, got[1].Odd)
	}
	if got[2].Libraries != nil || got[2].Odd != "" {
		t.Errorf("no detections: %v, odd %q", got[2].Libraries, got[2].Odd)
	}
	// the page itself is read all the same
	if got[3].Libraries != nil || got[3].Odd != "details.detected_tech is not an object" ||
		got[3].HTML != "<title>Odd</title>" {
		t.Errorf("an odd detected_tech: %+v", got[3])
	}
}

// The requests the CROWler kept of a page with their bodies are counted and
// weighed by kind of content; an empty body and one left out weigh nothing.
func TestClientWeighsKeptBodies(t *testing.T) {
	f, c := fakeAPI(t)
	ctx := context.Background()
	const site = "https://www.example.com/"
	id, err := c.Add(ctx, site, "x")
	if err != nil {
		t.Fatal(err)
	}
	with := fakeObject(site, "<title>Home</title>", nil)
	with["details"].(map[string]any)["scraped_data"] = map[string]any{"xhr": []map[string]any{
		{"url": site + "api/items", "method": "GET", "response_body": map[string]any{"items": []int{1, 2, 3}},
			"response_content_type": "application/json"},
		{"url": site + "app.js", "response_body": "var a = 1;", "response_content_type": "text/javascript"},
		{"url": site, "response_body": "<html></html>", "response_content_type": "text/html; charset=utf-8"},
		{"url": site + "logo.png", "response_body": "[binary data omitted]", "response_content_type": "image/png"},
		{"url": site + "empty", "response_body": "", "response_content_type": "text/plain"},
		{"url": site + "none", "response_body": nil},
	}}
	f.sources[site].objects = []map[string]any{with, fakeObject(site+"about", "<title>About</title>", nil)}

	var got []Object
	if _, err := c.Objects(ctx, id, t.TempDir(), func(o Object) error {
		got = append(got, o)
		return nil
	}); err != nil || len(got) != 2 {
		t.Fatalf("%d objects, %v", len(got), err)
	}
	o := got[0]
	if o.Requests != 6 || o.Odd != "" || len(o.BodyBytes) != 4 || o.BodyBytes["json"] != int64(len(`{"items":[1,2,3]}`)) ||
		o.BodyBytes["script"] != int64(len(`"var a = 1;"`)) || o.BodyBytes["page"] == 0 || o.BodyBytes["other"] == 0 ||
		o.BodyBytes["style"] != 0 {
		t.Errorf("kept bodies = %d requests, %v (odd %q)", o.Requests, o.BodyBytes, o.Odd)
	}
	if got[1].Requests != 0 || got[1].BodyBytes != nil {
		t.Errorf("a page with none kept: %d requests, %v", got[1].Requests, got[1].BodyBytes)
	}
	for mediaType, want := range map[string]string{"application/json": "json", "application/ld+json": "json",
		"text/javascript": "script", "application/x-javascript": "script", "TEXT/HTML": "page", "text/css": "style",
		"image/png": "other", "": "other"} {
		if got := bodyKind(mediaType); got != want {
			t.Errorf("bodyKind(%q) = %q, want %q", mediaType, got, want)
		}
	}
}

// A Source's pages are read a page of results at a time, and its states are
// told apart.
func TestClientPagesAndStates(t *testing.T) {
	ctx := context.Background()
	f, c := fakeAPI(t)
	site := "https://www.example.com/"
	for i := range pagesLimit + 3 {
		f.site[site] = append(f.site[site], fakePage(fmt.Sprintf("%sp/%d", site, i), ""))
	}
	id, err := c.Add(ctx, site, "x")
	if err != nil {
		t.Fatal(err)
	}
	first, more, err := c.Pages(ctx, id, 0)
	if err != nil || !more || len(first) != pagesLimit {
		t.Fatalf("first: %d, %v, %v", len(first), more, err)
	}
	rest, more, err := c.Pages(ctx, id, pagesLimit)
	if err != nil || more || len(rest) != 3 {
		t.Fatalf("rest: %d, %v, %v", len(rest), more, err)
	}
	if _, _, err := c.Pages(ctx, id+99, 0); err == nil || !strings.Contains(err.Error(), "status 404") {
		t.Errorf("pages of no source: %v", err)
	}

	for state, want := range map[string][2]bool{"completed": {true, false}, "error": {false, true},
		"processing": {false, false}, "new": {false, false}, "pending": {false, false}} {
		s := Source{State: state}
		if s.Done() != want[0] || s.Failed() != want[1] {
			t.Errorf("%s: done %v, failed %v", state, s.Done(), s.Failed())
		}
	}
	if SameSite("https://www.example.com/blog", "https://www.example.com/") {
		t.Error("a page under the site is taken for the site")
	}
}

// What the CROWler kept of each page is read one page at a time: the page's
// HTML, its links, and the answers the browser got for documents, in the
// order it got them. The answer is spooled to a file that is then removed.
func TestClientReadsWebObjects(t *testing.T) {
	ctx := context.Background()
	f, c := fakeAPI(t)
	site := "https://www.example.com/"
	script := fakeAnswer("Script", "https://cdn.example.net/lib.js", 0, nil)
	f.kept[site] = []map[string]any{
		fakeObject(site, "<title>Home</title>", []string{site + "about"},
			fakeAnswer("Document", site, 0, map[string]string{"server": "nginx", "set-cookie": "a=1\nb=2"}), script,
			fakeAnswer("document", "https://frames.example.net/embed", 0, nil),
			// what the page's scripts asked for, one of them twice
			fakeAnswer("XHR", "https://api.example.com/v1/items?p=1", 0, nil),
			fakeAnswer("Fetch", "https://api.example.com/v1/me", 0, nil),
			fakeAnswer("xhr", "https://api.example.com/v1/items?p=1", 0, nil), script,
			fakeAnswer("Image", site+"logo.png", 0, nil)),
		// a value of another type than is read is left out and named, and
		// the rest of the object is read: here an answer's media type. A
		// header that is not text is left out without a word.
		fakeObject(site+"odd", "<title>Odd</title>", []string{site + "odd"}, fakeAnswer("Document", site+"odd", 0, nil),
			map[string]any{"message": map[string]any{"method": responseReceived, "params": map[string]any{
				"type": "Document", "response": map[string]any{"url": site + "frame", "mimeType": 5,
					"headers": map[string]any{"server": "nginx", "nel": map[string]any{"max_age": 1}}}}}}),
		fakeObject(site, "", nil),
	}
	id, err := c.Add(ctx, site, "www.example.com")
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	var got []Object
	n, err := c.Objects(ctx, id, dir, func(o Object) error {
		got = append(got, o)
		return nil
	})
	if err != nil || n != 3 || len(got) != 3 {
		t.Fatalf("objects %d (%d given), %v", n, len(got), err)
	}
	odd := got[1]
	if !strings.Contains(odd.Odd, "response.mimeType") || !strings.HasSuffix(odd.Odd, "is a JSON number") ||
		odd.HTML != "<title>Odd</title>" || len(odd.Links) != 1 || len(odd.Documents) != 2 ||
		!slices.Equal(odd.Documents[1].Headers["Server"], []string{"nginx"}) || odd.Documents[1].Headers["Nel"] != nil {
		t.Fatalf("the object with a value of another type = %+v", odd)
	}
	if got[0].Odd != "" || got[2].Odd != "" {
		t.Errorf("an object that was read whole is named odd: %q, %q", got[0].Odd, got[2].Odd)
	}
	got = append(got[:1], got[2:]...)
	home := got[0]
	if home.Page != site || home.HTML != "<title>Home</title>" || !slices.Equal(home.Links, []string{site + "about"}) ||
		len(home.Documents) != 2 {
		t.Fatalf("the home page's object = %+v", home)
	}
	// a header's name is in its canonical form, and one sent twice is two
	doc := home.Documents[0]
	if doc.URL != site || doc.Status != 0 || doc.Type != "text/html" ||
		!slices.Equal(doc.Headers["Server"], []string{"nginx"}) ||
		!slices.Equal(doc.Headers["Set-Cookie"], []string{"a=1", "b=2"}) {
		t.Errorf("the page's own answer = %+v", doc)
	}
	if home.Documents[1].URL != "https://frames.example.net/embed" {
		t.Errorf("the frame's answer = %+v", home.Documents[1])
	}
	if !slices.Equal(home.Calls, []string{"https://api.example.com/v1/items?p=1", "https://api.example.com/v1/me"}) ||
		!slices.Equal(home.Scripts, []string{"https://cdn.example.net/lib.js"}) {
		t.Errorf("the page's calls = %v, its scripts = %v", home.Calls, home.Scripts)
	}
	if got[1].HTML != "" || len(got[1].Documents) != 0 {
		t.Errorf("the empty object = %+v", got[1])
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("the spooled answer was left behind: %v", left)
	}

	// a Source with no web objects has none, without an error
	if n, err := c.Objects(ctx, id+1, dir, func(Object) error { return errors.New("called") }); n != 0 || err != nil {
		t.Errorf("no objects: %d, %v", n, err)
	}
	// an error from the caller ends the reading
	stop := errors.New("stop")
	if n, err := c.Objects(ctx, id, dir, func(Object) error { return stop }); n != 1 || !errors.Is(err, stop) {
		t.Errorf("stopped: %d, %v", n, err)
	}
}

// An answer's status is read as a number or as text; one that is no status is
// not known.
func TestClientReadsAnAnswersStatus(t *testing.T) {
	for value, want := range map[string]int{"404": 404, "0": 0, "7": 0,
		// the CROWler stores the numbers of a web object's details as text
		`"301"`: 301, `"0"`: 0, `"OK"`: 0, "null": 0} {
		raw := fmt.Sprintf(`{"queries":{"has_more":false},"items":[{"html":"","details":{"performance":{"log_entries":[`+
			`{"message":{"method":"Network.responseReceived","params":{"type":"Document","response":`+
			`{"url":"https://www.example.com/","status":%s}}}}]}}}]}`, value)
		var docs []Answer
		var odd string
		if _, _, err := readObjects(strings.NewReader(raw), func(o Object) error {
			docs, odd = o.Documents, o.Odd
			return nil
		}); err != nil || len(docs) != 1 || docs[0].Status != want || odd != "" {
			t.Errorf("%s: %+v, odd %q, %v", value, docs, odd, err)
		}
	}
}

// The API gives 10 rows of a list that is asked for without a number. Every
// Source of a domain and every web object of a Source is read all the same,
// each once and in order, over as many requests as it takes.
func TestClientReadsWholeLists(t *testing.T) {
	ctx := context.Background()
	f, c := fakeAPI(t)
	const site, held = "https://www.example.com/", 23
	id, err := c.Add(ctx, site, "x")
	if err != nil {
		t.Fatal(err)
	}
	for i := range held {
		u := fmt.Sprintf("https://h%d.example.com/", i)
		if _, err := c.Add(ctx, u, "x"); err != nil {
			t.Fatal(err)
		}
		f.sources[site].objects = append(f.sources[site].objects, fakeObject(fmt.Sprint(site, i), "", nil))
	}

	oldRows, oldObjects := rowsLimit, objectsLimit
	t.Cleanup(func() { rowsLimit, objectsLimit = oldRows, oldObjects })
	for _, limit := range []int{oldObjects, 7} {
		rowsLimit, objectsLimit = limit, limit
		srcs, err := c.Statuses(ctx, "example.com")
		if err != nil || len(srcs) != held+1 {
			t.Fatalf("%d at a time: %d sources, %v", limit, len(srcs), err)
		}
		for i, s := range srcs {
			if s.ID != id+uint64(i) {
				t.Errorf("%d at a time: source %d is %d", limit, i, s.ID)
			}
		}
		var pages []string
		n, err := c.Objects(ctx, id, t.TempDir(), func(o Object) error {
			pages = append(pages, o.Page)
			return nil
		})
		if err != nil || n != held || len(pages) != held {
			t.Fatalf("%d at a time: %d web objects (%d given), %v", limit, n, len(pages), err)
		}
		for i, p := range pages {
			if p != fmt.Sprint(site, i) {
				t.Errorf("%d at a time: web object %d is of %s", limit, i, p)
			}
		}
	}
	if f.asked[pathObjects] != 1+4 || f.asked[pathStatuses] != 1+4 {
		t.Errorf("requests for web objects %d, for statuses %d", f.asked[pathObjects], f.asked[pathStatuses])
	}
}

// A CROWler whose lists do not say whether there is more of them is named as
// too old, and none of its lists is taken for whole.
func TestClientNamesAnOldCROWler(t *testing.T) {
	f, c := fakeAPI(t)
	f.old = true
	if _, err := c.Sources(context.Background(), "https://www.example.com/"); !errors.Is(err, errOldCROWler) {
		t.Errorf("statuses: %v", err)
	}
	if _, _, err := readObjects(strings.NewReader(`{"queries":{"limit":0},"items":[]}`),
		func(Object) error { return nil }); !errors.Is(err, errOldCROWler) {
		t.Errorf("web objects: %v", err)
	}
}

// An answer that is cut short, or longer than is read, gives what came
// before the cut and says that it is not all.
func TestClientReadsWhatCameOfACutAnswer(t *testing.T) {
	ctx := context.Background()
	f, c := fakeAPI(t)
	site := "https://www.example.com/"
	first := fakeObject(site, "<title>One</title>", nil)
	f.kept[site] = []map[string]any{first, fakeObject(site, "<title>Two</title>"+strings.Repeat(" ", 4096), nil)}
	id, err := c.Add(ctx, site, "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	count := func() (int, error) {
		return c.Objects(ctx, id, t.TempDir(), func(Object) error { return nil })
	}

	f.cutAt = 2048
	if n, err := count(); n != 1 || !errors.Is(err, errObjects) {
		t.Errorf("cut by the CROWler: %d, %v", n, err)
	}
	f.cutAt = 0
	old := maxObjects
	maxObjects = 2048
	t.Cleanup(func() { maxObjects = old })
	if n, err := count(); n != 1 || !errors.Is(err, errObjects) {
		t.Errorf("longer than is read: %d, %v", n, err)
	}
}
