// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/inventory/cloudflare"
	"github.com/owasp-amass/amass/v5/internal/inventory/route53"
)

// fakeRoute53API is a Route 53 account, as route53.Client reads it.
type fakeRoute53API struct {
	snap  route53.Snapshot
	asked []string
}

func (f *fakeRoute53API) Read(_ context.Context, only []string) (*route53.Snapshot, error) {
	f.asked = only
	return &f.snap, nil
}

// fakeCloudflareAPI is what a Cloudflare token sees.
type fakeCloudflareAPI struct{ snap cloudflare.Snapshot }

func (f *fakeCloudflareAPI) Read(context.Context, []string) (*cloudflare.Snapshot, error) {
	return &f.snap, nil
}

// reconcileWith runs amass reconcile -from a source over the services
// fixture, and returns the records and the summary.
func reconcileWith(t *testing.T, name string, source inventorySource) (string, string) {
	t.Helper()
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	req := exportRequest{operation: "export-reconcile", from: name, source: source}
	if err := exportReconcile(context.Background(), g, catalog, g.Assets["owasp.org"], req, time.Time{}, d); err != nil {
		t.Fatal(err)
	}
	return out.String(), errout.String()
}

// The public zones of a Route 53 account are compared with what Amass
// holds: names the account publishes that Amass has not seen, and names
// Amass found that no zone publishes. Private zones are left out, and an
// alias is compared by name alone.
func TestReconcileFromRoute53(t *testing.T) {
	api := &fakeRoute53API{snap: route53.Snapshot{Private: 2,
		Zones: []route53.Zone{{ID: "Z1", Name: "owasp.org"}},
		Records: []route53.Record{
			{Name: "owasp.org", Type: "NS", Values: []string{"ns1.owasp.org."}},
			{Name: "portal.owasp.org", Type: "A", Values: []string{"203.0.113.11"}},
			{Name: "unseen.owasp.org", Type: "A", Values: []string{"203.0.113.77"}},
			{Name: "cdn.owasp.org", Type: "A", Alias: "d1.cdn.example"},
			{Name: "*.owasp.org", Type: "CNAME", Values: []string{"owasp.org"}},
		}}}
	records, summary := reconcileWith(t, route53Name, &route53Source{api: api, zones: []string{"owasp.org"}})
	if len(api.asked) != 1 || api.asked[0] != "owasp.org" {
		t.Errorf("the zones setting was not passed on: %v", api.asked)
	}
	if !strings.Contains(summary, "Compared Route 53 with what Amass holds for owasp.org") ||
		!strings.Contains(summary, "2 private hosted zones are left out") {
		t.Errorf("summary:\n%s", summary)
	}
	for _, want := range []string{
		`"difference":"not_seen","reason":"never","kind":"name","asset":"unseen.owasp.org"`,
		`"difference":"not_seen","reason":"never","kind":"name","asset":"cdn.owasp.org"`,
		`"difference":"unknown_to_inventory","kind":"name","asset":"www.owasp.org"`,
	} {
		if !strings.Contains(records, want) {
			t.Errorf("no %s in:\n%s", want, records)
		}
	}
	if strings.Contains(records, `"asset":"portal.owasp.org"`) || strings.Contains(records, "d1.cdn.example") ||
		strings.Contains(records, `"asset":"*.owasp.org"`) {
		t.Errorf("a name both hold, an alias target or a wildcard was reported:\n%s", records)
	}
}

// A proxied Cloudflare record is compared by name alone: its address is
// the origin's, which Cloudflare does not publish.
func TestReconcileFromCloudflare(t *testing.T) {
	api := &fakeCloudflareAPI{snap: cloudflare.Snapshot{
		Zones: []cloudflare.Zone{{ID: "z1", Name: "owasp.org"}},
		Records: []cloudflare.Record{
			{Name: "portal.owasp.org", Type: "A", Content: "192.0.2.99", Proxied: true},
			{Name: "unseen.owasp.org", Type: "MX", Content: "mail.example"},
		}}}
	records, summary := reconcileWith(t, cloudflareName, &cloudflareSource{api: api})
	if !strings.Contains(summary, "Compared Cloudflare with what Amass holds for owasp.org") ||
		!strings.Contains(summary, "1 proxied records are compared by name alone") {
		t.Errorf("summary:\n%s", summary)
	}
	if strings.Contains(records, "192.0.2.99") || strings.Contains(records, `"asset":"portal.owasp.org"`) ||
		strings.Contains(records, "mail.example") {
		t.Errorf("a proxied origin or an MX host was compared:\n%s", records)
	}
	if !strings.Contains(records, `"kind":"name","asset":"unseen.owasp.org"`) {
		t.Errorf("records:\n%s", records)
	}
}

// The accounts are named in -from, set up from options.export.<name> and
// their stored credentials, and take only the zones setting.
func TestAccountSources(t *testing.T) {
	if !knownSource(route53Name) || !knownSource(cloudflareName) || !knownSource(netboxName) || knownSource("bogus") {
		t.Error("-from names the wrong sources")
	}
	if knownSystem(route53Name) {
		t.Error("an account that is only read is a system things are put into")
	}
	none := func(string, string) (string, error) { return "", nil }
	noEnv := func(string) (string, bool) { return "", false }
	if _, err := newRoute53Source(nil, none, noEnv); err == nil || !strings.Contains(err.Error(), "Route53 apikey") {
		t.Errorf("Route 53 with no key: %v", err)
	}
	env := map[string]string{"AWS_ACCESS_KEY_ID": "AKIDEXAMPLE", "AWS_SECRET_ACCESS_KEY": "s"}
	made, err := newRoute53Source(map[string]string{"zones": "owasp.org, acme.example"}, none,
		func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil || strings.Join(made.(*route53Source).zones, "|") != "owasp.org|acme.example" {
		t.Errorf("Route 53 from the environment: %v", err)
	}
	if _, err := newCloudflareSource(nil, none, noEnv); err == nil || !strings.Contains(err.Error(), "Cloudflare apikey") {
		t.Errorf("Cloudflare with no token: %v", err)
	}
	failing := func(string, string) (string, error) { return "", errors.New("the store is locked") }
	if _, err := newCloudflareSource(nil, failing, noEnv); err == nil || !strings.Contains(err.Error(), "locked") {
		t.Errorf("a store that fails: %v", err)
	}
	if err := checkSettings(route53Name, map[string]string{"region": "x"}, accountSettings[route53Name]); err == nil {
		t.Error("a setting an account does not have was taken")
	}
}

// amass reconcile takes only the flags reconcile reads, refuses what -from
// cannot name, and is amass export reconcile.
func TestReconcileCommand(t *testing.T) {
	var out, errout bytes.Buffer
	for _, flag := range []string{"-apply", "-include", "-tlp"} {
		if err := RunReconcile(nil, &out, &errout, []string{flag, "x"}); err == nil ||
			!strings.Contains(err.Error(), "not defined") {
			t.Errorf("amass reconcile took %s: %v", flag, err)
		}
	}
	if err := RunReconcile(nil, &out, &errout, []string{"-d", "owasp.org", "extra"}); err == nil ||
		!strings.Contains(err.Error(), "usage: amass reconcile [flags]") {
		t.Errorf("an extra argument: %v", err)
	}
	g := graphtest.PlannedGraph{}
	err := runExport(context.Background(), g, exportRequest{operation: "export-reconcile", domain: "owasp.org",
		from: "bogus"}, delivery{format: export.FormatJSONL, out: &out, errout: &errout})
	if err == nil || !strings.Contains(err.Error(), "route53") || !strings.Contains(err.Error(), "cloudflare") {
		t.Errorf("-from bogus: %v", err)
	}
	if exportOps["reconcile"] != "export-reconcile" {
		t.Error("amass export reconcile is gone")
	}
}
