// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crowler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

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
	if err := c.Ready(context.Background()); !errors.Is(err, errOldCROWler) {
		t.Errorf("ready: %v", err)
	}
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
