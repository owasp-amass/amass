// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package misp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
)

var at = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func input() Input {
	return Input{Subject: "owasp.org",
		Assets: []export.Asset{
			{Kind: "domain", Asset: "owasp.org", FirstStored: "2026-01-02T00:00:00Z", LastSeen: "2026-12-14T00:00:00Z"},
			{Kind: "name", Asset: "www.owasp.org"},
			{Kind: "address", Asset: "203.0.113.11"},
			{Kind: "network", Asset: "203.0.113.0/24"},
			{Kind: "asn", Asset: "AS64496"},
			{Kind: "url", Asset: "https://www.owasp.org/"},
			{Kind: "service", Asset: "203.0.113.11:tcp:22"},
			{Kind: "service", Asset: "www.owasp.org:tcp:443"},
			{Kind: "service", Asset: "2001:db8::7:tcp:443"},
			{Kind: "software", Asset: "nginx", Version: "1.18.0"},
			{Kind: "organization", Asset: "OWASP Foundation"},
			{Kind: "account", Asset: "123456789012"},
			{Kind: "name", Asset: "www.owasp.org"},
		},
		Findings: []export.Finding{
			{Title: "Remote access is exposed", Asset: "203.0.113.11", Detail: "ssh on 22", Severity: "high"},
			{Title: "Software with a known exploited vulnerability", Asset: "www.owasp.org", Severity: "critical",
				Vulnerability: "cve-2021-23017", Software: "nginx 1.18.0"},
		}}
}

func TestBuild(t *testing.T) {
	e, err := Build(input(), Options{At: at, TLP: "amber"})
	if err != nil {
		t.Fatal(err)
	}
	b := e.Event
	if b.UUID != EventUUID("OWASP.org ") || b.Distribution != "0" || b.SharingGroupID != "0" || b.Published ||
		b.Date != "2026-12-15" || b.Info != "OWASP Amass: the attack surface of owasp.org" ||
		len(b.Tag) != 1 || b.Tag[0].Name != "tlp:amber" {
		t.Errorf("event %+v", b)
	}
	var got []string
	for _, a := range b.Attribute {
		if a.ToIDS || a.Distribution != "5" || a.UUID == "" {
			t.Errorf("an attribute is for detection, or does not take the event's distribution: %+v", a)
		}
		got = append(got, a.Type+" "+a.Value)
	}
	want := []string{"AS 64496", "domain owasp.org", "hostname www.owasp.org", "hostname|port www.owasp.org|443",
		"ip-dst 203.0.113.0/24", "ip-dst 203.0.113.11", "ip-dst|port 2001:db8::7|443", "ip-dst|port 203.0.113.11|22",
		"text Remote access is exposed: 203.0.113.11 (ssh on 22)",
		"text Software with a known exploited vulnerability: www.owasp.org", "text nginx 1.18.0",
		"url https://www.owasp.org/", "vulnerability CVE-2021-23017"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("attributes\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if b.Attribute[1].FirstSeen != "2026-01-02T00:00:00Z" {
		t.Errorf("first seen %+v", b.Attribute[1])
	}
	// the same subject is the same event and the same attributes next time
	again, _ := Build(input(), Options{At: at.Add(24 * time.Hour), TLP: "none", Distribution: AllCommunities})
	if again.Event.UUID != b.UUID || again.Event.Attribute[0].UUID != b.Attribute[0].UUID ||
		len(again.Event.Tag) != 0 || again.Event.Distribution != "3" {
		t.Errorf("a second run: %+v", again.Event)
	}
	var buf bytes.Buffer
	if err := e.Write(&buf); err != nil || !strings.Contains(buf.String(), `"to_ids": false`) {
		t.Errorf("%v\n%s", err, buf.String())
	}
}

func TestOptions(t *testing.T) {
	for name, settings := range map[string]map[string]string{
		"a word":                {"distribution": "all"},
		"too wide":              {"distribution": "5"},
		"a group with no ID":    {"distribution": "4"},
		"a group not by number": {"distribution": "4", "sharing_group": "partners"},
	} {
		if _, err := ReadOptions(settings); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	opt, err := ReadOptions(map[string]string{"distribution": "4", "sharing_group": "7"})
	if err != nil || opt.Distribution != SharingGroup {
		t.Fatalf("%v %+v", err, opt)
	}
	e, _ := Build(input(), Options{At: at, Distribution: opt.Distribution, SharingGroup: opt.SharingGroup})
	if e.Event.Distribution != "4" || e.Event.SharingGroupID != "7" {
		t.Errorf("%+v", e.Event)
	}
	if opt, err := ReadOptions(nil); err != nil || opt.Distribution != YourOrganisation {
		t.Errorf("no settings: %v %+v", err, opt)
	}
	if err := (Options{TLP: "purple"}).Check(); err == nil {
		t.Error("a mark that is not one was taken")
	}
}

const testKey = "not-a-real-key"

// fakeMISP holds events by UUID, as MISP's REST API does.
type fakeMISP struct {
	mu       sync.Mutex
	events   map[string]Body
	requests []string
	oldStyle bool
}

func (f *fakeMISP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if r.Header.Get("Authorization") != testKey {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"name":"Authentication failed. Please make sure you pass the API key of an API enabled user along in the Authorization header.","message":"Authentication failed.","url":"/events/view"}`)
		return
	}
	var e Event
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &e)
	}
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/events/view/"):
		held, ok := f.events[strings.TrimPrefix(r.URL.Path, "/events/view/")]
		if !ok {
			if f.oldStyle {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprint(w, `{"name":"Invalid event.","message":"Invalid event.","url":"/events/view"}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprint(w, `{"name":"Invalid event","message":"Invalid event","url":"/events/view"}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"Event":{"id":"42","uuid":%q}}`, held.UUID)
	case r.Method == http.MethodGet && r.URL.Path == "/servers/getVersion":
		_, _ = fmt.Fprint(w, `{"version":"2.5.20"}`)
	case r.URL.Path == "/events/add":
		if len(e.Event.Attribute) > 0 && e.Event.Attribute[0].ToIDS {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.events[e.Event.UUID] = e.Event
		_, _ = fmt.Fprintf(w, `{"Event":{"id":"42","uuid":%q}}`, e.Event.UUID)
	case strings.HasPrefix(r.URL.Path, "/events/edit/"):
		f.events[e.Event.UUID] = e.Event
		_, _ = fmt.Fprintf(w, `{"Event":{"id":"42","uuid":%q}}`, e.Event.UUID)
	default:
		http.NotFound(w, r)
	}
}

func testClient(t *testing.T, key string, f *fakeMISP) *Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := New(map[string]string{"url": srv.URL + "/"}, key)
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	return c
}

// The first run creates the event, and every run after updates it.
func TestPutCreatesThenUpdates(t *testing.T) {
	for _, oldStyle := range []bool{false, true} {
		f := &fakeMISP{events: map[string]Body{}, oldStyle: oldStyle}
		c := testClient(t, testKey, f)
		e, _ := Build(input(), Options{At: at})
		res, err := c.Put(context.Background(), e)
		if err != nil || !res.Created || res.EventID != "42" || res.Attributes != len(e.Event.Attribute) {
			t.Fatalf("%v %+v", err, res)
		}
		res, err = c.Put(context.Background(), e)
		if err != nil || res.Created || res.EventID != "42" {
			t.Fatalf("%v %+v", err, res)
		}
		want := "GET /events/view/" + e.Event.UUID + "|POST /events/add|GET /events/view/" + e.Event.UUID +
			"|POST /events/edit/" + e.Event.UUID
		if got := strings.Join(f.requests, "|"); got != want {
			t.Errorf("requests %s", got)
		}
	}
}

func TestRefusalSaysWhatMISPSaid(t *testing.T) {
	f := &fakeMISP{events: map[string]Body{}}
	e, _ := Build(input(), Options{At: at})
	_, err := testClient(t, "wrong-key", f).Put(context.Background(), e)
	if err == nil || !strings.Contains(err.Error(), "Authentication failed") || strings.Contains(err.Error(), "wrong-key") {
		t.Errorf("%v", err)
	}
	for name, c := range map[string]struct {
		settings map[string]string
		key      string
	}{
		"no url":       {map[string]string{}, testKey},
		"in the clear": {map[string]string{"url": "http://misp.acme.example"}, testKey},
		"no key":       {map[string]string{"url": "https://misp.acme.example"}, ""},
	} {
		if _, err := New(c.settings, c.key); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

func TestCheck(t *testing.T) {
	if err := testClient(t, testKey, &fakeMISP{events: map[string]Body{}}).Check(context.Background()); err != nil {
		t.Error(err)
	}
	if err := testClient(t, "wrong-key", &fakeMISP{events: map[string]Body{}}).Check(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "Authentication failed") {
		t.Errorf("%v", err)
	}
}
