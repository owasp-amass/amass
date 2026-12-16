// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package soar

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/export/alert"
)

// fakeSOAR answers as SOAR's REST API does: a container a source data
// identifier, a duplicate refused with the one it has, a search by
// identifier and label, and an update of a container's status.
type fakeSOAR struct {
	mu      sync.Mutex
	boxes   []map[string]any
	updates map[int]string
	refuse  string
}

func (f *fakeSOAR) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("ph-auth-token") != "t0ken" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"failed": true, "message": "Invalid token"}`)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/rest/container":
		var box map[string]any
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &box); err != nil || box["name"] == nil || box["label"] == nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"failed": true, "message": "name and label are required"}`)
			return
		}
		if box["source_data_identifier"] == f.refuse {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"failed": true, "message": "Severity \"critical\" is not valid"}`)
			return
		}
		for i, b := range f.boxes {
			if b["source_data_identifier"] == box["source_data_identifier"] && b["label"] == box["label"] {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprintf(w, `{"existing_container_id": %d, "failed": true, "message": "duplicate"}`, i+1)
				return
			}
		}
		f.boxes = append(f.boxes, box)
		_, _ = fmt.Fprintf(w, `{"id": %d, "success": true}`, len(f.boxes))
	case r.Method == http.MethodGet && r.URL.Path == "/rest/container":
		sdi, _ := strconv.Unquote(r.URL.Query().Get("_filter_source_data_identifier"))
		label, _ := strconv.Unquote(r.URL.Query().Get("_filter_label"))
		var data []map[string]any
		for i, b := range f.boxes {
			if (sdi == "" || b["source_data_identifier"] == sdi) && (label == "" || b["label"] == label) {
				status := "new"
				if s, ok := f.updates[i+1]; ok {
					status = s
				}
				data = append(data, map[string]any{"id": i + 1, "status": status})
			}
		}
		raw, _ := json.Marshal(map[string]any{"count": len(data), "data": data})
		_, _ = w.Write(raw)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/rest/container/"):
		id, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/rest/container/"))
		var up map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &up)
		f.updates[id], _ = up["status"].(string)
		_, _ = fmt.Fprintf(w, `{"id": %d, "success": true}`, id)
	default:
		http.NotFound(w, r)
	}
}

func items() []alert.Item {
	return []alert.Item{
		{Fingerprint: "f1", Severity: "high", Title: "Software with a known vulnerability", Asset: "nginx 1.18.0",
			Via: "www.owasp.org:443", Rule: "CVE-2021-23017", Vulnerability: "CVE-2021-23017", Fix: "Update it"},
		{Fingerprint: "f2", Severity: "medium", Title: "Remote access exposed", Asset: "198.51.100.7",
			Rule: "exposure/remote_access", Detail: "SSH answers from anywhere"},
		{Fingerprint: "f3", Severity: "low", Title: "Staff named in public records", Rule: "people/named_staff",
			Count: 14},
		{Fingerprint: "f4", Severity: "info", Title: strings.Repeat("é", 300), Asset: "mail.owasp.org",
			Rule: "x/y"},
	}
}

// Each new finding is one container with one artifact, under its
// fingerprint; a finding SOAR already holds is not told twice, and a
// refusal stops the run and says how many were taken.
func TestSend(t *testing.T) {
	f := &fakeSOAR{updates: map[int]string{}}
	ts := httptest.NewServer(f)
	defer ts.Close()
	c, err := New(map[string]string{"url": ts.URL + "/", "tenant": "3"}, " t0ken ")
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.Send(context.Background(), "owasp.org", items())
	if err != nil || n != 4 || len(f.boxes) != 4 {
		t.Fatalf("sent %d, %v; SOAR holds %d", n, err, len(f.boxes))
	}
	first := f.boxes[0]
	if first["label"] != DefaultLabel || first["severity"] != "high" || first["source_data_identifier"] != "f1" ||
		first["name"] != "CVE-2021-23017 in nginx 1.18.0 on www.owasp.org:443 (owasp.org)" ||
		first["description"] != "Update it" || first["tenant_id"] != float64(3) {
		t.Errorf("the first container is %v", first)
	}
	art := first["artifacts"].([]any)[0].(map[string]any)
	cef := art["cef"].(map[string]any)
	if art["source_data_identifier"] != "f1" || cef["destinationDnsDomain"] != "www.owasp.org" ||
		cef["destinationPort"] != float64(443) || cef["cs2"] != "CVE-2021-23017" || cef["cs3"] != "owasp.org" ||
		cef["cs4"] != "nginx 1.18.0" {
		t.Errorf("the first artifact is %v", art)
	}
	addr := f.boxes[1]["artifacts"].([]any)[0].(map[string]any)["cef"].(map[string]any)
	if addr["destinationAddress"] != "198.51.100.7" || f.boxes[1]["severity"] != "medium" {
		t.Errorf("an address finding's artifact is %v", addr)
	}
	if data := f.boxes[2]["data"].(map[string]any); data["count"] != float64(14) || f.boxes[2]["severity"] != "low" {
		t.Errorf("a count finding's data is %v", data)
	}
	long := f.boxes[3]["name"].(string)
	if len(long) > maxName || !strings.HasPrefix(long, "é") || strings.ContainsRune(long, '�') ||
		f.boxes[3]["artifacts"].([]any)[0].(map[string]any)["cef"].(map[string]any)["destinationDnsDomain"] !=
			"mail.owasp.org" {
		t.Errorf("a long name is %q", long)
	}

	// told again: SOAR keeps the containers it has
	if n, err := c.Send(context.Background(), "owasp.org", items()); err != nil || n != 4 || len(f.boxes) != 4 {
		t.Errorf("sent again %d, %v; SOAR holds %d", n, err, len(f.boxes))
	}

	f.refuse = "f6"
	more := []alert.Item{{Fingerprint: "f5", Severity: "high", Title: "A", Rule: "r"},
		{Fingerprint: "f6", Severity: "high", Title: "B", Rule: "r"}}
	n, err = c.Send(context.Background(), "owasp.org", more)
	if n != 1 || err == nil || !strings.Contains(err.Error(), `Severity "critical" is not valid`) ||
		strings.Contains(err.Error(), "t0ken") {
		t.Errorf("a refusal: %d, %v", n, err)
	}
}

// A finding that is gone closes its container only when the settings
// allow it, and a container already closed is left as it is.
func TestResolve(t *testing.T) {
	f := &fakeSOAR{updates: map[int]string{}}
	ts := httptest.NewServer(f)
	defer ts.Close()
	off, err := New(map[string]string{"url": ts.URL}, "t0ken")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := off.Send(context.Background(), "owasp.org", items()[:2]); err != nil {
		t.Fatal(err)
	}
	if n, err := off.Resolve(context.Background(), "owasp.org", []string{"f1"}); n != 0 || err != nil ||
		len(f.updates) != 0 {
		t.Fatalf("resolve off: %d, %v, %v", n, err, f.updates)
	}
	on, err := New(map[string]string{"url": ts.URL, "resolve": "true"}, "t0ken")
	if err != nil {
		t.Fatal(err)
	}
	f.updates[2] = "closed"
	n, err := on.Resolve(context.Background(), "owasp.org", []string{"f1", "f2", "gone-before"})
	if n != 3 || err != nil || f.updates[1] != "closed" || len(f.updates) != 1+1 {
		t.Errorf("resolve on: %d, %v, %v", n, err, f.updates)
	}
	// another label's containers are not this client's
	other, _ := New(map[string]string{"url": ts.URL, "resolve": "true", "label": "amass"}, "t0ken")
	delete(f.updates, 1)
	if n, err := other.Resolve(context.Background(), "owasp.org", []string{"f1"}); n != 1 || err != nil ||
		len(f.updates) != 1 {
		t.Errorf("another label closed %v", f.updates)
	}
}

func TestCheck(t *testing.T) {
	ts := httptest.NewServer(&fakeSOAR{updates: map[int]string{}})
	defer ts.Close()
	good, _ := New(map[string]string{"url": ts.URL}, "t0ken")
	if err := good.Check(context.Background()); err != nil {
		t.Errorf("check: %v", err)
	}
	bad, _ := New(map[string]string{"url": ts.URL}, "wrong")
	if err := bad.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "Invalid token") ||
		strings.Contains(err.Error(), "wrong") {
		t.Errorf("a wrong token: %v", err)
	}
}

func TestNew(t *testing.T) {
	for _, c := range []struct {
		settings map[string]string
		token    string
		want     string
	}{
		{map[string]string{}, "t", "needs url"},
		{map[string]string{"url": "http://soar.owasp.org"}, "t", "url"},
		{map[string]string{"url": "https://soar.owasp.org", "tenant": "first"}, "t", "tenant's number"},
		{map[string]string{"url": "https://soar.owasp.org", "resolve": "sometimes"}, "t", `"true" or "false"`},
		{map[string]string{"url": "https://soar.owasp.org"}, " ", "amass secrets set -set export SOAR apikey"},
	} {
		if _, err := New(c.settings, c.token); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.settings, err, c.want)
		}
	}
	c, err := New(map[string]string{"url": "https://soar.owasp.org/", "label": "amass", "resolve": "true"}, "t")
	if err != nil || c.base != "https://soar.owasp.org" || c.label != "amass" || !c.resolve {
		t.Errorf("%+v, %v", c, err)
	}
}
