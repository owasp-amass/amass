// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/internal/inventory/azuredns"
	"github.com/owasp-amass/amass/v5/internal/inventory/clouddns"
)

type fakeAzureDNSAPI struct{ snap azuredns.Snapshot }

func (f *fakeAzureDNSAPI) Read(context.Context, []string) (*azuredns.Snapshot, error) {
	return &f.snap, nil
}

type fakeGoogleDNSAPI struct{ snap clouddns.Snapshot }

func (f *fakeGoogleDNSAPI) Read(context.Context, []string) (*clouddns.Snapshot, error) {
	return &f.snap, nil
}

// The public zones of an Azure subscription are compared as Route 53's
// are: an alias by name alone, a CNAME's target not at all.
func TestReconcileFromAzureDNS(t *testing.T) {
	api := &fakeAzureDNSAPI{snap: azuredns.Snapshot{
		Zones: []azuredns.Zone{{ID: "/subscriptions/s/z", Name: "owasp.org"}},
		Records: []azuredns.Record{
			{Name: "portal.owasp.org", Type: "A", Values: []string{"203.0.113.11"}},
			{Name: "unseen.owasp.org", Type: "A", Alias: "/subscriptions/s/publicIPAddresses/ip1"},
			{Name: "docs.owasp.org", Type: "CNAME", Values: []string{"docs.example"}},
		}}}
	records, summary := reconcileWith(t, azureDNSName, &azureDNSSource{api: api})
	if !strings.Contains(summary, "Compared Azure DNS with what Amass holds for owasp.org") {
		t.Errorf("summary:\n%s", summary)
	}
	if !strings.Contains(records, `"kind":"name","asset":"unseen.owasp.org"`) ||
		strings.Contains(records, `"asset":"portal.owasp.org"`) || strings.Contains(records, "docs.example") {
		t.Errorf("records:\n%s", records)
	}
}

// The public zones of a Google Cloud project are compared, and the
// private ones counted.
func TestReconcileFromGoogleDNS(t *testing.T) {
	api := &fakeGoogleDNSAPI{snap: clouddns.Snapshot{Private: 1,
		Zones: []clouddns.Zone{{ID: "owasp", Name: "owasp.org"}},
		Records: []clouddns.Record{
			{Name: "portal.owasp.org", Type: "A", Values: []string{"203.0.113.11"}},
			{Name: "unseen.owasp.org", Type: "TXT", Values: []string{`"v=spf1 -all"`}},
		}}}
	records, summary := reconcileWith(t, googleDNSName, &googleDNSSource{api: api})
	if !strings.Contains(summary, "Compared Google Cloud DNS with what Amass holds for owasp.org") ||
		!strings.Contains(summary, "1 private zones are left out") {
		t.Errorf("summary:\n%s", summary)
	}
	if !strings.Contains(records, `"kind":"name","asset":"unseen.owasp.org"`) || strings.Contains(records, "spf1") {
		t.Errorf("records:\n%s", records)
	}
}

// Azure is set up from its settings and the stored application
// credentials; Google from a stored key or the file the Google Cloud
// tools' variable names.
func TestCloudAccountSetUp(t *testing.T) {
	stored := func(values map[string]string) secretOf {
		return func(source, field string) (string, error) { return values[source+"/"+field], nil }
	}
	noEnv := func(string) (string, bool) { return "", false }
	_, err := newAzureDNSSource(map[string]string{"tenant": "t1"}, stored(nil), noEnv)
	if err == nil || !strings.Contains(err.Error(), "subscription") || !strings.Contains(err.Error(), "AzureDNS username") {
		t.Errorf("Azure with nothing stored: %v", err)
	}
	if _, err := newAzureDNSSource(map[string]string{"tenant": "t1", "subscription": "s1", "zones": "owasp.org"},
		stored(map[string]string{"AzureDNS/username": "app", "AzureDNS/secret": "s"}), noEnv); err != nil {
		t.Errorf("Azure set up: %v", err)
	}
	if err := checkSettings(azureDNSName, map[string]string{"tenant": "t", "subscription": "s"},
		accountSettings[azureDNSName]); err != nil {
		t.Errorf("Azure's settings: %v", err)
	}

	if _, err := newGoogleDNSSource(nil, stored(nil), noEnv); err == nil ||
		!strings.Contains(err.Error(), "GOOGLE_APPLICATION_CREDENTIALS") {
		t.Errorf("Google with no key: %v", err)
	}
	file := filepath.Join(t.TempDir(), "key.json")
	if err := os.WriteFile(file, []byte(`{"type":"authorized_user"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(k string) (string, bool) { return file, k == envGoogleCredentials }
	if _, err := newGoogleDNSSource(nil, stored(nil), env); err == nil || !strings.Contains(err.Error(), "authorized_user") {
		t.Errorf("a user's credentials in the file: %v", err)
	}
	missing := func(string) (string, bool) { return filepath.Join(t.TempDir(), "none.json"), true }
	if _, err := newGoogleDNSSource(nil, stored(nil), missing); err == nil || !strings.Contains(err.Error(), "key file") {
		t.Errorf("a key file that is not there: %v", err)
	}
	if err := checkSettings(googleDNSName, map[string]string{"tenant": "t"}, accountSettings[googleDNSName]); err == nil {
		t.Error("Google took Azure's setting")
	}
}
