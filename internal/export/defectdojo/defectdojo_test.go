// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package defectdojo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// dojo is a DefectDojo that keeps tests by title in the engagements it
// has, and answers an import as DefectDojo does.
type dojo struct {
	mu          sync.Mutex
	key         string
	engagements map[string]bool
	tests       map[string]int
	calls       []map[string]string
	problems    []string
}

func (d *dojo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r.Header.Get("Authorization") != "Token "+d.key {
		http.Error(w, `{"detail":"Invalid token."}`, http.StatusUnauthorized)
		return
	}
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		d.problems = append(d.problems, "not a form: "+err.Error())
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	call := map[string]string{"path": r.URL.Path}
	for name, values := range r.MultipartForm.Value {
		call[name] = values[0]
	}
	if files := r.MultipartForm.File["file"]; len(files) == 1 {
		f, _ := files[0].Open()
		data, _ := io.ReadAll(f)
		call["file"], call["file_name"] = string(data), files[0].Filename
	}
	d.calls = append(d.calls, call)

	where := call["product_name"] + "/" + call["engagement_name"]
	total := func(n int) map[string]any { return map[string]any{"total": map[string]int{"active": n, "total": n}} }
	answer := func(test int, statistics map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"test_id": test, "engagement_id": 7, "product_id": 3,
			"statistics": statistics})
	}
	switch r.URL.Path {
	case "/api/v2/reimport-scan/":
		test, ok := d.tests[where+"/"+call["test_title"]]
		switch {
		case ok:
			answer(test, map[string]any{"before": total(4), "after": total(5), "delta": map[string]any{
				"created": total(2), "closed": total(1), "reactivated": total(0), "untouched": total(3)}})
		case call["auto_create_context"] == "true":
			d.engagements[where] = true
			d.tests[where+"/"+call["test_title"]] = 12
			answer(12, map[string]any{"after": total(6)})
		default:
			http.Error(w, `{"detail":"A test could not be found!"}`, http.StatusNotFound)
		}
	case "/api/v2/import-scan/":
		if !d.engagements[where] {
			http.Error(w, `{"message":"Engagement not found"}`, http.StatusBadRequest)
			return
		}
		d.tests[where+"/"+call["test_title"]] = 11
		answer(11, map[string]any{"after": total(6)})
	default:
		d.problems = append(d.problems, fmt.Sprintf("%s %s", r.Method, r.URL.Path))
		http.NotFound(w, r)
	}
}

// A subject's first log makes its test in an engagement that is there;
// the next is imported again into that test. Nothing is closed and
// nothing is created unless the settings say so.
func TestImport(t *testing.T) {
	d := &dojo{key: "k3y", engagements: map[string]bool{"Attack Surface/Amass": true}, tests: map[string]int{}}
	ts := httptest.NewServer(d)
	defer ts.Close()
	settings := map[string]string{"url": ts.URL + "/", "product": "Attack Surface", "engagement": "Amass"}
	ctx := context.Background()

	c, err := New(settings, "k3y")
	if err != nil {
		t.Fatal(err)
	}
	first, err := c.Import(ctx, []byte(`{"version":"2.1.0"}`), "Acme Example")
	if err != nil {
		t.Fatal(err)
	}
	if !first.NewTest || first.Test != 11 || first.Engagement != 7 || first.Product != 3 || !first.Counted ||
		first.Created != 6 || first.Active != 6 || first.Closed != 0 {
		t.Errorf("the first import: %+v", first)
	}
	if len(d.calls) != 2 || d.calls[0]["path"] != "/api/v2/reimport-scan/" || d.calls[1]["path"] != "/api/v2/import-scan/" {
		t.Fatalf("the requests made: %v", d.calls)
	}
	for _, call := range d.calls {
		if call["scan_type"] != "SARIF" || call["test_title"] != "OWASP Amass: Acme Example" ||
			call["product_name"] != "Attack Surface" || call["engagement_name"] != "Amass" ||
			call["close_old_findings"] != "false" || call["auto_create_context"] != "" || call["product_type_name"] != "" ||
			call["file"] != `{"version":"2.1.0"}` || call["file_name"] != "amass.sarif" {
			t.Errorf("a request: %v", call)
		}
	}

	second, err := c.Import(ctx, []byte(`{}`), "Acme Example")
	if err != nil {
		t.Fatal(err)
	}
	if second.NewTest || second.Test != 11 || second.Created != 2 || second.Closed != 1 || second.Reactivated != 0 ||
		second.Untouched != 3 || second.Active != 5 || len(d.calls) != 3 {
		t.Errorf("the second import: %+v after %d requests", second, len(d.calls))
	}
	// another subject has a test of its own
	if other, err := c.Import(ctx, []byte(`{}`), "Acme Holdings"); err != nil || !other.NewTest {
		t.Errorf("another subject: %+v, %v", other, err)
	}

	// the settings let it close what is gone, and create what is missing
	settings["close"], settings["create"], settings["product_type"], settings["environment"] = "true", "TRUE",
		"Research", "Production"
	settings["engagement"] = "New Engagement"
	c, err = New(settings, "k3y")
	if err != nil {
		t.Fatal(err)
	}
	d.calls = nil
	made, err := c.Import(ctx, []byte(`{}`), "Acme Example")
	if err != nil || !made.NewTest || made.Test != 12 || made.Created != 6 {
		t.Errorf("an import that creates: %+v, %v", made, err)
	}
	if len(d.calls) != 1 || d.calls[0]["auto_create_context"] != "true" || d.calls[0]["close_old_findings"] != "true" ||
		d.calls[0]["product_type_name"] != "Research" || d.calls[0]["environment"] != "Production" {
		t.Errorf("the request of an import that creates and closes: %v", d.calls)
	}
	if len(d.problems) > 0 {
		t.Errorf("problems: %v", d.problems)
	}
}

// What cannot be imported is an error that says what DefectDojo said and
// never repeats the key; settings that make no sense are refused.
func TestImportRefused(t *testing.T) {
	d := &dojo{key: "k3y", engagements: map[string]bool{}, tests: map[string]int{}}
	ts := httptest.NewServer(d)
	defer ts.Close()
	settings := map[string]string{"url": ts.URL, "product": "Attack Surface", "engagement": "Missing"}
	ctx := context.Background()

	c, _ := New(settings, "k3y")
	if _, err := c.Import(ctx, []byte(`{}`), "Acme Example"); err == nil ||
		!strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "Engagement not found") {
		t.Errorf("an engagement that is not there: %v", err)
	}
	if len(d.tests) != 0 || len(d.engagements) != 0 {
		t.Errorf("something was created: %v %v", d.tests, d.engagements)
	}
	wrong, _ := New(settings, "s3cret-wrong")
	if _, err := wrong.Import(ctx, []byte(`{}`), "Acme Example"); err == nil || !strings.Contains(err.Error(), "401") ||
		strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a wrong key: %v", err)
	}

	for name, err := range map[string]error{
		"no settings":   newError(nil, "k"),
		"no engagement": newError(map[string]string{"url": "https://dojo.acme.example", "product": "p"}, "k"),
		"no key":        newError(settings, ""),
		"in the clear": newError(map[string]string{"url": "http://dojo.acme.example", "product": "p",
			"engagement": "e"}, "k"),
		"a setting that is not yes or no": newError(map[string]string{"url": "https://dojo.acme.example",
			"product": "p", "engagement": "e", "close": "always"}, "k"),
	} {
		if err == nil {
			t.Errorf("%s was not refused", name)
		}
	}
	if err := newError(nil, "k"); err == nil || !strings.Contains(err.Error(), "url, product, engagement") {
		t.Errorf("no settings: %v", err)
	}
	if err := newError(settings, ""); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export DefectDojo apikey") {
		t.Errorf("no key: %v", err)
	}
}

func newError(settings map[string]string, key string) error {
	_, err := New(settings, key)
	return err
}

// An answer with no counts is a log taken with nothing known of it.
func TestReadResult(t *testing.T) {
	if res := readResult([]byte("accepted")); res.Counted || res.Test != 0 {
		t.Errorf("an answer that is not JSON: %+v", res)
	}
	if res := readResult([]byte(`{"test_id": 4}`)); res.Counted || res.Test != 4 || res.NewTest {
		t.Errorf("an answer with no statistics: %+v", res)
	}
}
