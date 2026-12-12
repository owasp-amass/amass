// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package export

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// received is what a test server was sent.
type received struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
}

func (r *received) record(req *http.Request) string {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, req)
	r.bodies = append(r.bodies, string(body))
	return string(body)
}

func many(n int) []Record {
	out := make([]Record, n)
	for i := range out {
		out[i] = sample()[i%3]
	}
	return out
}

// changed is two changes, as records to send.
func changed() []Record {
	return Records([]Change{
		{Schema: ChangeSchema, Time: "2026-12-12T06:00:00Z", Subject: "acme.example", SubjectType: "FQDN",
			Since: "2026-12-05T06:00:00Z", Change: ChangeNew, Object: ObjectAsset, Type: "FQDN",
			Asset: "vpn.acme.example", AssetID: "7"},
		{Schema: ChangeSchema, Time: "2026-12-12T06:00:00Z", Subject: "acme.example", SubjectType: "FQDN",
			Since: "2026-12-05T06:00:00Z", Change: ChangeQuiet, Object: ObjectRelation, Type: "dns",
			Asset: "www.acme.example", Relation: "dns_record", To: "198.51.100.7", ToType: "IPAddress"},
	})
}

// Splunk is sent event objects one after another at the collector's event
// address, with the token as its authorization, a batch a request.
func TestSendSplunk(t *testing.T) {
	var got received
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.record(r)
		_, _ = io.WriteString(w, `{"text":"Success","code":0}`)
	}))
	defer srv.Close()

	s, err := NewSender(Splunk, map[string]string{"url": srv.URL + "/", "index": "security"}, " tok-1 ")
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.Send(context.Background(), many(sendBatch+3))
	if err != nil || n != sendBatch+3 {
		t.Fatalf("sent %d: %v", n, err)
	}
	if len(got.requests) != 2 {
		t.Fatalf("%d requests", len(got.requests))
	}
	req := got.requests[0]
	if req.URL.Path != "/services/collector/event" || req.Header.Get("Authorization") != "Splunk tok-1" ||
		req.Method != http.MethodPost {
		t.Errorf("request: %s %s %q", req.Method, req.URL.Path, req.Header.Get("Authorization"))
	}
	events := strings.Split(strings.TrimSpace(got.bodies[1]), "\n")
	if len(events) != 3 {
		t.Fatalf("the second batch has %d events", len(events))
	}
	var event struct {
		Time       int64   `json:"time"`
		Index      string  `json:"index"`
		Source     string  `json:"source"`
		Sourcetype string  `json:"sourcetype"`
		Event      Finding `json:"event"`
	}
	if err := json.Unmarshal([]byte(events[0]), &event); err != nil {
		t.Fatal(err)
	}
	if event.Time != 1797055200 || event.Index != "security" || event.Source != "amass" ||
		event.Sourcetype != "amass:finding" || event.Event.Schema != FindingSchema || event.Event.Lens == "" {
		t.Errorf("event = %+v", event)
	}
}

// Elastic is sent each document after a create action, and what its
// answer says it refused is an error though the request succeeded.
func TestSendElastic(t *testing.T) {
	var got received
	reply := `{"errors":false}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.record(r)
		_, _ = io.WriteString(w, reply)
	}))
	defer srv.Close()

	s, err := NewSender(Elastic, map[string]string{"url": srv.URL}, "key-1")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.Send(context.Background(), Records(sample())); err != nil || n != 3 {
		t.Fatalf("sent %d: %v", n, err)
	}
	req := got.requests[0]
	if req.URL.Path != "/amass-findings/_bulk" || req.Header.Get("Authorization") != "ApiKey key-1" ||
		req.Header.Get("Content-Type") != "application/x-ndjson" || !strings.Contains(req.URL.RawQuery, "filter_path") {
		t.Errorf("request: %s?%s %q", req.URL.Path, req.URL.RawQuery, req.Header.Get("Authorization"))
	}
	lines := strings.Split(strings.TrimSpace(got.bodies[0]), "\n")
	if len(lines) != 6 || lines[0] != `{"create":{}}` || !strings.Contains(lines[1], `"@timestamp":"2026-12-12T06:00:00Z"`) ||
		!strings.Contains(lines[1], `"schema":"amass.finding/1"`) || strings.Contains(lines[1], "TimeGenerated") {
		t.Errorf("body = %v", lines)
	}

	reply = `{"errors":true,"items":[{"create":{}},{"create":{"error":{"type":"mapper_parsing_exception","reason":"bad field"}}}]}`
	n, err := s.Send(context.Background(), Records(sample()))
	if err == nil || n != 0 || !strings.Contains(err.Error(), "mapper_parsing_exception: bad field") {
		t.Errorf("a refused document: %d, %v", n, err)
	}
	reply = `not json`
	if _, err := s.Send(context.Background(), Records(sample())); err == nil {
		t.Error("an answer that cannot be read was taken for success")
	}
}

// Sentinel is signed in to as the stored application, and sent a JSON array
// for the rule's stream with the token it was given.
func TestSendSentinel(t *testing.T) {
	var got received
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := got.record(r)
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			if !strings.Contains(body, "client_secret=s3") || !strings.Contains(body, "grant_type=client_credentials") ||
				!strings.Contains(body, "scope="+url.QueryEscape(sentinelScope)) {
				http.Error(w, "bad sign-in", http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"access_token":"bearer-1"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	settings := map[string]string{"endpoint": srv.URL, "rule": "dcr-1", "stream": "Custom-Amass_CL", "tenant": "t-1",
		"client_id": "app-1", "authority": srv.URL}
	s, err := NewSender(Sentinel, settings, "s3")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.Send(context.Background(), Records(sample())); err != nil || n != 3 {
		t.Fatalf("sent %d: %v", n, err)
	}
	if len(got.requests) != 2 || got.requests[0].URL.Path != "/t-1/oauth2/v2.0/token" {
		t.Fatalf("requests: %d", len(got.requests))
	}
	req := got.requests[1]
	if req.URL.Path != "/dataCollectionRules/dcr-1/streams/Custom-Amass_CL" ||
		req.URL.Query().Get("api-version") != sentinelAPI || req.Header.Get("Authorization") != "Bearer bearer-1" {
		t.Errorf("request: %s?%s %q", req.URL.Path, req.URL.RawQuery, req.Header.Get("Authorization"))
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(got.bodies[1]), &rows); err != nil || len(rows) != 3 ||
		rows[0]["TimeGenerated"] != "2026-12-12T06:00:00Z" || rows[0]["kind"] != "known_exploited" {
		t.Errorf("rows = %v, %v", rows, err)
	}

	// a sign-in refused sends no findings, and its secret is not repeated
	s, _ = NewSender(Sentinel, settings, "wrong-secret")
	n, err := s.Send(context.Background(), Records(sample()))
	if err == nil || n != 0 || !strings.Contains(err.Error(), "sign-in") || strings.Contains(err.Error(), "wrong-secret") {
		t.Errorf("a refused sign-in: %d, %v", n, err)
	}
	// nothing to send asks for no token
	before := len(got.requests)
	if n, err := s.Send(context.Background(), nil); err != nil || n != 0 || len(got.requests) != before {
		t.Errorf("no findings: %d, %v", n, err)
	}
}

// Changes go where the settings for changes say, or to their own defaults,
// never among the findings: a Sentinel stream feeds one table.
func TestSendChanges(t *testing.T) {
	var got received
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.record(r)
		_, _ = io.WriteString(w, `{"errors":false,"access_token":"b"}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	splunk, _ := NewSender(Splunk, map[string]string{"url": srv.URL, "sourcetype": "custom:finding"}, "t")
	elastic, _ := NewSender(Elastic, map[string]string{"url": srv.URL, "changes_index": "surface-changes"}, "k")
	if n, err := splunk.Send(ctx, changed()); err != nil || n != 2 {
		t.Fatalf("splunk: %d, %v", n, err)
	}
	if n, err := elastic.Send(ctx, changed()); err != nil || n != 2 {
		t.Fatalf("elastic: %d, %v", n, err)
	}
	if !strings.Contains(got.bodies[0], `"sourcetype":"amass:change"`) ||
		!strings.Contains(got.bodies[0], `"schema":"amass.change/1"`) {
		t.Errorf("splunk was sent %s", got.bodies[0])
	}
	if got.requests[1].URL.Path != "/surface-changes/_bulk" ||
		!strings.Contains(got.bodies[1], `{"@timestamp":"2026-12-12T06:00:00Z","schema":"amass.change/1"`) {
		t.Errorf("elastic was sent %s %s", got.requests[1].URL.Path, got.bodies[1])
	}

	settings := map[string]string{"endpoint": srv.URL, "rule": "dcr-1", "stream": "Custom-Findings_CL", "tenant": "t-1",
		"client_id": "app-1", "authority": srv.URL}
	sentinel, _ := NewSender(Sentinel, settings, "s")
	before := len(got.requests)
	if n, err := sentinel.Send(ctx, changed()); err == nil || n != 0 || len(got.requests) != before ||
		!strings.Contains(err.Error(), "options.export.sentinel lacks changes_stream") {
		t.Errorf("changes with no stream for them: %d, %v", n, err)
	}
	settings["changes_stream"] = "Custom-Changes_CL"
	sentinel, _ = NewSender(Sentinel, settings, "s")
	if n, err := sentinel.Send(ctx, changed()); err != nil || n != 2 {
		t.Fatalf("sentinel: %d, %v", n, err)
	}
	last := len(got.requests) - 1
	var rows []map[string]any
	if err := json.Unmarshal([]byte(got.bodies[last]), &rows); err != nil || len(rows) != 2 ||
		rows[1]["TimeGenerated"] != "2026-12-12T06:00:00Z" || rows[1]["change"] != ChangeQuiet ||
		!strings.HasSuffix(got.requests[last].URL.Path, "/streams/Custom-Changes_CL") {
		t.Errorf("sentinel was sent %s %s, %v", got.requests[last].URL.Path, got.bodies[last], err)
	}
}

// A refusal says how many were taken before it, with the status and what
// the system said, and never the token.
func TestSendStopsAtARefusal(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls++; calls > 1 {
			http.Error(w, `{"text":"Invalid token","code":4}`+strings.Repeat(" x", 2000), http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, `{"text":"Success","code":0}`)
	}))
	defer srv.Close()

	s, err := NewSender(Splunk, map[string]string{"url": srv.URL}, "secret-token")
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.Send(context.Background(), many(sendBatch*3))
	if n != sendBatch || err == nil {
		t.Fatalf("sent %d: %v", n, err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "403") || !strings.Contains(msg, "Invalid token") || strings.Contains(msg, "secret-token") ||
		len(msg) > maxRefusal+200 || calls != 2 {
		t.Errorf("after %d calls: %s", calls, msg)
	}
}

// A destination needs its settings, and an address a token is safe on.
func TestNewSender(t *testing.T) {
	if _, err := NewSender("syslog", nil, "t"); err == nil || !strings.Contains(err.Error(), "elastic, sentinel, splunk") {
		t.Errorf("an unknown destination: %v", err)
	}
	_, err := NewSender(Splunk, map[string]string{"url": "https://splunk.example:8088"}, " ")
	if err == nil || !strings.Contains(err.Error(), "amass secrets set -set export Splunk apikey") {
		t.Errorf("a missing token: %v", err)
	}
	_, err = NewSender(Sentinel, map[string]string{"endpoint": "https://ingest.example", "rule": "dcr-1"}, "s")
	if err == nil || !strings.Contains(err.Error(), "options.export.sentinel lacks client_id, stream, tenant") {
		t.Errorf("missing settings: %v", err)
	}
	_, err = NewSender(Elastic, map[string]string{"url": "https://elastic.example:9200", "indx": "a"}, "k")
	if err == nil || !strings.Contains(err.Error(), "options.export.elastic accepts url, index, changes_index, differences_index, assets_index, not indx") {
		t.Errorf("a setting it does not have: %v", err)
	}
	for _, address := range []string{"http://splunk.example:8088", "splunk.example", "ftp://splunk.example", ""} {
		if _, err := NewSender(Splunk, map[string]string{"url": address}, "t"); err == nil {
			t.Errorf("%q was taken for a safe address", address)
		}
	}
	for _, address := range []string{"https://splunk.example:8088", "http://localhost:8088", "http://127.0.0.1:8088",
		"http://[::1]:8088"} {
		if _, err := NewSender(Splunk, map[string]string{"url": address}, "t"); err != nil {
			t.Errorf("%q: %v", address, err)
		}
	}
	for _, d := range Destinations() {
		required, _ := Settings(d)
		if len(required) == 0 || CredentialSource(d) == "" || CredentialField(d) == "" {
			t.Errorf("%s has no settings, no name or no secret", d)
		}
	}
}
