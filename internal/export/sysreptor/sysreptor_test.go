// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package sysreptor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/export/ticket"
)

const project = "3fae023a-2632-4c88-a0ea-97ab5eb64c94"

func tickets(t *testing.T) []ticket.Ticket {
	t.Helper()
	findings := []export.Finding{
		{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "medium",
			Asset: "vpn.acme.example", AssetType: "FQDN", AttackStep: "Use a remote service", Tactic: "Initial Access",
			Techniques: []string{"T1133"}, Fix: "Put it behind a gateway", Detail: "Answers on <b>vpn</b>"},
		{Lens: "exposure", Kind: "remote_access", Title: "Remote access open to the Internet", Severity: "high",
			Asset: "3389/tcp", AssetType: "Service", Via: "198.51.100.7", AttackStep: "Use a remote service",
			Tactic: "Initial Access", Techniques: []string{"T1133", "T1021.001"}, Fix: "Put it behind a gateway",
			Detail: "Answers on 3389/tcp"},
		{Lens: "vulns", Kind: "known_vulnerability", Title: "Software with a known vulnerability", Severity: "high",
			Asset: "nginx 1.18.0", AssetType: "Product", Via: "www.acme.example:443", Vulnerability: "cve-2021-23017",
			Detail: "A resolver flaw", Fix: "Update the software"},
		{Lens: "people", Kind: "named_staff", Title: "Staff named in public records", Severity: "low",
			Asset: "Pat Example", AssetType: "Person"},
		{Lens: "people", Kind: "named_staff", Title: "Staff named in public records", Severity: "low", Count: 14},
		{Lens: "mail", Kind: "spoofable", Title: "Mail anyone can send as the domain", Severity: "info"},
	}
	made, _, err := ticket.Tickets("Organization", "Acme Example", findings, export.SeverityInfo)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

// There is one finding for each kind of finding and each vulnerability,
// with a severity and no CVSS vector, the assets it affects, where to
// read more, and its key as the last line of the description. No person
// is named, and collected text is not markup.
func TestBuild(t *testing.T) {
	made := tickets(t)
	findings := Build(made)
	if len(findings) != 4 {
		t.Fatalf("%d findings", len(findings))
	}
	by := map[string]Finding{}
	for i, f := range findings {
		by[f.Data.Title] = f
		if f.Status != "in-progress" || f.Key != made[i].Key || !strings.HasSuffix(f.Data.Description, "Amass key: "+f.Key) ||
			len(f.Data.AffectedComponents) == 0 || f.Data.References == nil ||
			!strings.Contains(f.Data.Summary, "for Acme Example") {
			t.Errorf("the finding %+v", f)
		}
	}
	remote := by["Remote access open to the Internet"]
	if remote.Data.Severity != "high" || strings.Join(remote.Data.AffectedComponents, " ") != "198.51.100.7:3389 vpn.acme.example" ||
		remote.Data.Recommendation != "Put it behind a gateway" ||
		!strings.Contains(remote.Data.Description, "**Attack step:** Use a remote service") ||
		!strings.Contains(remote.Data.Description, "**MITRE ATT&amp;CK:** Initial Access: T1021.001, T1133") ||
		strings.Join(remote.Data.References, " ") != "https://attack.mitre.org/techniques/T1021/001/ "+
			"https://attack.mitre.org/techniques/T1133/" || !strings.Contains(remote.Data.Summary, "Affected: 2.") {
		t.Errorf("a kind of finding: %+v", remote.Data)
	}
	vuln := by["CVE-2021-23017: Software with a known vulnerability"]
	if vuln.Data.Severity != "high" || strings.Join(vuln.Data.AffectedComponents, "") != "nginx 1.18.0 on www.acme.example:443" ||
		strings.Join(vuln.Data.References, "") != "https://www.cve.org/CVERecord?id=CVE-2021-23017" ||
		!strings.HasPrefix(vuln.Data.Description, "A resolver flaw\n\nAmass key: ") {
		t.Errorf("a vulnerability: %+v", vuln.Data)
	}
	people := by["Staff named in public records"]
	if strings.Join(people.Data.AffectedComponents, "") != "15, counted and not named" || people.Data.Severity != "low" {
		t.Errorf("people: %+v", people.Data)
	}
	if mail := by["Mail anyone can send as the domain"]; strings.Join(mail.Data.AffectedComponents, "") != "1, counted and not named" ||
		mail.Data.Severity != "info" || mail.Data.Description != "Amass key: "+mail.Key {
		t.Errorf("a finding that names no asset: %+v", mail.Data)
	}

	var written bytes.Buffer
	if err := Write(&written, findings); err != nil {
		t.Fatal(err)
	}
	text := written.String()
	if strings.Contains(text, "Pat Example") || strings.Contains(text, "cvss") || strings.Contains(text, `"Key"`) ||
		strings.Contains(text, "<b>") {
		t.Errorf("the file names a person, scores a finding, writes the key as a field or keeps markup:\n%s", text)
	}
	var list []map[string]any
	if err := json.Unmarshal(written.Bytes(), &list); err != nil || len(list) != 4 || list[0]["status"] != "in-progress" {
		t.Errorf("the file is not the list reptor reads: %v\n%s", err, text)
	}
	written.Reset()
	if err := Write(&written, nil); err != nil || strings.TrimSpace(written.String()) != "[]" {
		t.Errorf("no findings: %q, %v", written.String(), err)
	}
	// collected text is not markup, and what is not named is counted
	detail := Build([]ticket.Ticket{{Key: "amass-0123456789abcdef", Subject: "acme.example", Title: "A & B", Severity: "low",
		Assets: []string{"a.acme.example"}, Unnamed: 2}})[0].Data
	if detail.Title != "A &amp; B" || strings.Join(detail.AffectedComponents, "; ") != "a.acme.example; and 2 more that are not named" {
		t.Errorf("a title with a mark, and assets not named: %+v", detail)
	}
	// a finding affects something: with no asset at all, the subject
	if of := Build([]ticket.Ticket{{Subject: "acme.example", Title: "T"}})[0].Data.AffectedComponents; len(of) != 1 ||
		of[0] != "acme.example" {
		t.Errorf("a finding with nothing affected: %v", of)
	}
}

// TestSample writes the sample file where AMASS_SYSREPTOR_SAMPLE names,
// for a check with SysReptor's own command line library.
func TestSample(t *testing.T) {
	path := os.Getenv("AMASS_SYSREPTOR_SAMPLE")
	if path == "" {
		t.Skip("AMASS_SYSREPTOR_SAMPLE is not set")
	}
	var written bytes.Buffer
	if err := Write(&written, Build(tickets(t))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, written.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// reptor stands in for a SysReptor: one project's findings.
type reptor struct {
	token    string
	findings []map[string]any
	calls    []string
}

func (s *reptor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.calls = append(s.calls, r.Method+" "+r.URL.Path)
	if r.Header.Get("Authorization") != "Bearer "+s.token {
		http.Error(w, `{"detail":"Invalid token."}`, http.StatusUnauthorized)
		return
	}
	if r.URL.Path != "/api/v1/pentestprojects/"+project+"/findings/" {
		http.Error(w, `{"detail":"Not found."}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(s.findings)
	case http.MethodPost:
		body, _ := io.ReadAll(r.Body)
		var f map[string]any
		if json.Unmarshal(body, &f) != nil || f["data"] == nil || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, `{"data":["This field is required."]}`, http.StatusBadRequest)
			return
		}
		f["id"] = fmt.Sprintf("00000000-0000-4000-8000-%012d", len(s.findings)+1)
		s.findings = append(s.findings, f)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(f)
	default:
		http.Error(w, "", http.StatusMethodNotAllowed)
	}
}

// The client reads what the project holds, tells Amass's findings by
// their key wherever a tester left it, adds a finding, and changes
// nothing else. A refusal says what SysReptor said, and never the token.
func TestClient(t *testing.T) {
	findings := Build(tickets(t))
	s := &reptor{token: "sysreptor_t0ken", findings: []map[string]any{
		{"id": "11111111-1111-4111-8111-111111111111", "data": map[string]any{"title": "Written by a tester",
			"description": "Nothing of Amass's"}},
		{"id": "22222222-2222-4222-8222-222222222222", "data": map[string]any{"title": "Remote access, as the tester " +
			"put it", "description": "Rewritten.\n\n" + keyLabel + findings[0].Key, "affected_components": []string{"vpn.acme.example"}}},
	}}
	ts := httptest.NewServer(s)
	defer ts.Close()
	ctx := context.Background()
	c, err := New(map[string]string{"url": ts.URL + "/", "project": strings.ToUpper(project)}, s.token)
	if err != nil {
		t.Fatal(err)
	}
	if c.Label() != "SysReptor project "+project {
		t.Errorf("the label: %q", c.Label())
	}
	held, err := c.Held(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if h := held[findings[0].Key]; len(held) != 1 || h.ID != "22222222-2222-4222-8222-222222222222" ||
		h.Title != "Remote access, as the tester put it" || strings.Join(h.Components, "") != "vpn.acme.example" {
		t.Errorf("what the project holds: %+v", held)
	}
	id, err := c.Create(ctx, findings[1])
	if err != nil || id != "00000000-0000-4000-8000-000000000003" {
		t.Fatalf("a finding added: %q, %v", id, err)
	}
	added := s.findings[2]["data"].(map[string]any)
	if s.findings[2]["status"] != "in-progress" || added["title"] != findings[1].Data.Title || added["cvss"] != nil ||
		added["severity"] != findings[1].Data.Severity || s.findings[2]["Key"] != nil {
		t.Errorf("what was sent: %v", s.findings[2])
	}
	if held, err = c.Held(ctx); err != nil || len(held) != 2 || held[findings[1].Key].ID != id {
		t.Errorf("what the project holds now: %+v, %v", held, err)
	}
	if strings.Join(s.calls, "; ") != "GET /api/v1/pentestprojects/"+project+"/findings/; POST /api/v1/pentestprojects/"+
		project+"/findings/; GET /api/v1/pentestprojects/"+project+"/findings/" {
		t.Errorf("the requests: %v", s.calls)
	}

	wrong, err := New(map[string]string{"url": ts.URL, "project": project}, "another")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Held(ctx); err == nil || !strings.Contains(err.Error(), "401") ||
		!strings.Contains(err.Error(), "Invalid token") || strings.Contains(err.Error(), "another") {
		t.Errorf("a token SysReptor does not know: %v", err)
	}
	if _, err := wrong.Create(ctx, findings[0]); err == nil {
		t.Error("a finding was added with a token SysReptor does not know")
	}
	ts.Close()
	if _, err := c.Held(ctx); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Errorf("a SysReptor that is not there: %v", err)
	}
}

// The settings are where SysReptor is and the project's ID; the address
// is https, and the token is not a setting.
func TestNew(t *testing.T) {
	ok := map[string]string{"url": "https://sysreptor.example/", "project": project}
	if _, err := New(ok, "t"); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		settings map[string]string
		token    string
		want     string
	}{
		"nothing":          {nil, "t", "needs url and project"},
		"no project":       {map[string]string{"url": "https://sysreptor.example"}, "t", "needs url and project"},
		"http":             {map[string]string{"url": "http://sysreptor.example", "project": project}, "t", "must be https"},
		"a project's name": {map[string]string{"url": "https://sysreptor.example", "project": "Q1 test"}, "t", "is not a project's ID"},
		"a project's address": {map[string]string{"url": "https://sysreptor.example", "project": "projects/" + project}, "t",
			"is not a project's ID"},
		"no token": {ok, "", "amass secrets set -set export SysReptor apikey"},
	} {
		if _, err := New(c.settings, c.token); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if strings.Join(Settings(), ",") != "url,project" {
		t.Errorf("the settings: %v", Settings())
	}
}
