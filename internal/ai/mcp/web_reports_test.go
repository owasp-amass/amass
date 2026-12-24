// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/lens"
)

// Every report of the menu is given for a stored domain, by a link that
// only reads, and says so when a subject is missing or not stored.
func TestWebReports(t *testing.T) {
	f := newWebFixture(t)
	f.links.Runner.Graph = namedGraph{graphtest.ServicesFixture()}
	link := f.link(false)
	var menu []webReportItem
	if code := f.get(link+"/api/reports", &menu); code != http.StatusOK || len(menu) != len(lens.ReportRules()) {
		t.Fatalf("reports = %d %+v", code, menu)
	}
	for _, r := range menu {
		q := url.Values{"name": {r.Name}, "subject": {"owasp.org"}}
		if r.NeedsOther {
			var refused map[string]string
			if code := f.get(link+"/api/report?"+q.Encode(), &refused); code == http.StatusOK || refused["error"] == "" {
				t.Errorf("%s without a second subject = %d %v", r.Name, code, refused)
			}
			q.Set("other", "www.owasp.org")
		}
		var ans struct {
			webSubject
			lens.ReportView
			Error string
		}
		if code := f.get(link+"/api/report?"+q.Encode(), &ans); code != http.StatusOK || ans.Subject != "owasp.org" ||
			ans.ID == "" || ans.Title != r.Title || ans.Tables == nil {
			t.Errorf("%s = %d %s %+v", r.Name, code, ans.Error, ans)
		}
	}
	var refused map[string]string
	for _, q := range []string{"name=nothing&subject=owasp.org", "name=email", "name=email&subject=missing.example"} {
		if code := f.get(link+"/api/report?"+q, &refused); code == http.StatusOK || refused["error"] == "" {
			t.Errorf("%s = %d %v", q, code, refused)
		}
	}
}

func TestWebAssets(t *testing.T) {
	f := newWebFixture(t)
	f.links.Runner.Graph = namedGraph{graphtest.ServicesFixture()}
	var list webAssetList
	if code := f.get(f.link(false)+"/api/assets?subject=owasp.org", &list); code != http.StatusOK ||
		list.Subject != "owasp.org" || len(list.Assets) == 0 {
		t.Fatalf("assets = %d %+v", code, list)
	}
	n := 0
	for _, c := range list.Kinds {
		n += c
	}
	named := false
	for _, a := range list.Assets {
		named = named || (a.Kind == "domain" || a.Kind == "name") && strings.HasSuffix(a.Asset, "owasp.org")
	}
	if n != len(list.Assets) || !named {
		t.Errorf("%d of %d assets are counted, the domain among them: %v", n, len(list.Assets), named)
	}
}
