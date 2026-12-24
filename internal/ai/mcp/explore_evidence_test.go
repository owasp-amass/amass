// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

func evidenceFixture(t *testing.T) (*webFixture, string) {
	f := newWebFixture(t)
	f.links.Runner.Graph = namedGraph{graphtest.ServicesFixture()}
	return f, f.link(false)
}

// A name of a report leads to the asset of that name, also with a port or an
// address in front, and never to one that only resembles it.
func TestAssetNamed(t *testing.T) {
	f, link := evidenceFixture(t)
	for name, want := range map[string]string{"www.owasp.org": "www.owasp.org", "www.owasp.org:443": "www.owasp.org",
		"https://portal.owasp.org/login": "portal.owasp.org"} {
		var node struct{ Label string }
		if code := f.get(link+"/api/named?name="+url.QueryEscape(name), &node); code != http.StatusOK || node.Label != want {
			t.Errorf("%s = %d %q", name, code, node.Label)
		}
	}
	for _, name := range []string{"owasp", "portal.owasp", ""} {
		var refused map[string]string
		if code := f.get(link+"/api/named?name="+url.QueryEscape(name), &refused); code == http.StatusOK {
			t.Errorf("%q was found: %v", name, refused)
		}
	}
}

// The evidence of a finding is drawn with the stored relations that lead to
// it from what it was found for, and lit apart from them.
func TestEvidenceIsDrawnFromItsRoot(t *testing.T) {
	f, link := evidenceFixture(t)
	var v evidenceView
	if code := f.get(link+"/api/evidence?root=owasp.org&paths=portal.owasp.org~svc-ssh~cert-ssh,missing", &v); code != http.StatusOK {
		t.Fatalf("evidence = %d", code)
	}
	if !slices.Equal(v.Lit, []string{"portal.owasp.org", "svc-ssh", "cert-ssh"}) || len(v.Nodes) != 4 {
		t.Errorf("lit %v of %+v", v.Lit, v.Nodes)
	}
	var edges []string
	for _, e := range v.Edges {
		edges = append(edges, e.From+" "+e.Label+" "+e.To)
	}
	if !slices.Equal(edges, []string{"owasp.org node portal.owasp.org", "portal.owasp.org port svc-ssh", "svc-ssh certificate cert-ssh"}) {
		t.Errorf("edges = %q", edges)
	}

	// what leads to a certificate alone is found: its service and host
	v = evidenceView{}
	f.get(link+"/api/evidence?root=owasp.org&paths=cert-ssh", &v)
	if len(v.Nodes) != 4 || len(v.Edges) != 3 || len(v.Lit) != 1 {
		t.Errorf("a certificate alone: %+v", v)
	}
	var refused map[string]string
	if code := f.get(link+"/api/evidence?root=owasp.org", &refused); code == http.StatusOK {
		t.Error("evidence without paths was drawn")
	}
}

// The findings report gives the evidence of each row, and what it read
// answers for the assets it is about until it is old.
func TestFindingsLeadToTheirAssetsAndBack(t *testing.T) {
	f, link := evidenceFixture(t)
	var before assetFindingsView
	if f.get(link+"/api/asset_findings?id=svc-ssh", &before); before.Read || before.Subject == nil ||
		before.Subject.Label != "owasp.org" {
		t.Errorf("before the report is read: %+v", before)
	}

	var ans struct{ lens.ReportView }
	if code := f.get(link+"/api/report?name=findings&subject=owasp.org", &ans); code != http.StatusOK || len(ans.Tables) != 1 {
		t.Fatalf("findings = %d %+v", code, ans)
	}
	with := 0
	for _, r := range ans.Tables[0].Rows {
		with += min(1, len(r.Evidence))
	}
	if with == 0 {
		t.Error("no finding has evidence")
	}

	var on assetFindingsView
	f.get(link+"/api/asset_findings?id=portal.owasp.org", &on)
	if !on.Read || len(on.Findings) == 0 || on.Findings[0].Title == "" {
		t.Errorf("findings on the host = %+v", on)
	}
	now := time.Now().Add(findingsKept + time.Minute)
	f.links.Now = func() time.Time { return now }
	on = assetFindingsView{}
	if f.get(f.link(false)+"/api/asset_findings?id=portal.owasp.org", &on); on.Read {
		t.Error("findings read long ago still answer")
	}
	if f.get(f.link(false)+"/api/asset_findings?id=portal.owasp.org&read=true", &on); !on.Read || len(on.Findings) == 0 {
		t.Errorf("findings looked for = %+v", on)
	}
}

// The vulnerabilities of one program are one problem of the asset, counted.
func TestProblemsOnAnAsset(t *testing.T) {
	var links VizLinks
	found := links.keepFindings(graph.Asset{ID: "1", Type: "FQDN"}, []export.Finding{
		{Severity: "medium", Title: "CVE", Detail: "nginx", Vulnerability: "CVE-2020-0001", Evidence: [][]string{{"2", "3"}}},
		{Severity: "medium", Title: "CVE", Detail: "nginx", Vulnerability: "CVE-2020-0002", Evidence: [][]string{{"2", "3"}}},
		{Severity: "info", Title: "No HSTS", AssetID: "2"}, {Severity: "info", Title: "Elsewhere", AssetID: "9"}})
	if found[0].AssetID != "3" {
		t.Errorf("the program's asset is %q", found[0].AssetID)
	}
	on := problemsOn(found, "2")
	if len(on) != 2 || on[0].Vulnerabilities != 2 || on[1].Title != "No HSTS" {
		t.Errorf("problems = %+v", on)
	}
	if got := problemsOn(found, "3"); len(got) != 1 || !strings.Contains(got[0].Detail, "nginx") {
		t.Errorf("problems of the program = %+v", got)
	}
}
