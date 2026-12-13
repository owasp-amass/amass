// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/internal/export"
	"github.com/owasp-amass/amass/v5/internal/graph/graphtest"
	"github.com/owasp-amass/amass/v5/internal/inventory"
	"github.com/owasp-amass/amass/v5/internal/inventory/jiraassets"
)

// assetsStub answers as an Assets workspace with one object type, 7, whose
// objects are host names kept in the attribute Name.
type assetsStub struct {
	mu      sync.Mutex
	names   []string
	status  map[string]string
	created []string
}

func (s *assetsStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/objecttype/7/attributes"):
		_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "70", "name": "Name"}, {"id": "71", "name": "Status"}})
	case strings.HasSuffix(r.URL.Path, "/object/aql"):
		values := []map[string]any{}
		for i, name := range s.names {
			attrs := []map[string]any{{"objectTypeAttributeId": "70",
				"objectAttributeValues": []map[string]any{{"value": name}}}}
			if status := s.status[name]; status != "" {
				attrs = append(attrs, map[string]any{"objectTypeAttributeId": "71",
					"objectAttributeValues": []map[string]any{{"value": "9", "displayValue": status}}})
			}
			values = append(values, map[string]any{"id": i + 1, "label": name, "attributes": attrs})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"values": values, "isLast": true})
	case strings.HasSuffix(r.URL.Path, "/object/create"):
		body, _ := io.ReadAll(r.Body)
		var o struct {
			Attributes []struct {
				Values []struct {
					Value string `json:"value"`
				} `json:"objectAttributeValues"`
			} `json:"attributes"`
		}
		_ = json.Unmarshal(body, &o)
		s.created = append(s.created, o.Attributes[0].Values[0].Value)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "99"})
	default:
		http.NotFound(w, r)
	}
}

func assetsSystem(t *testing.T, stub *assetsStub) jiraAssetsSystem {
	t.Helper()
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)
	client, err := jiraassets.New(srv.URL+"/v1", jiraassets.Auth{Email: "amass@acme.example", Token: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	return jiraAssetsSystem{api: client, opt: jiraassets.Options{StatusAttribute: "Status",
		Mappings: []jiraassets.Mapping{{Kind: inventory.Name, TypeID: "7"}}}}
}

// -to jira-assets shows the names the workspace has no object for and
// changes nothing; with -apply it creates them; -from jira-assets
// compares the objects with what Amass holds; and there are no files.
func TestJiraAssets(t *testing.T) {
	g := graphtest.ServicesFixture()
	catalog := graphtest.VendorCatalog{PlanCatalog: graphtest.TestOAMCatalog}
	root := g.Assets["owasp.org"]
	ctx := context.Background()

	stub := &assetsStub{names: []string{"www.owasp.org", "portal.owasp.org", "unseen.owasp.org"},
		status: map[string]string{"portal.owasp.org": "Retired"}}
	var out, errout bytes.Buffer
	d := delivery{format: export.FormatJSONL, to: jiraAssetsName, out: &out, errout: &errout}
	req := exportRequest{operation: "export-inventory", system: assetsSystem(t, stub)}
	if err := exportToSystem(ctx, g, catalog, root, req, d); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "create name owasp.org") || strings.Contains(out.String(), "create name www.owasp.org") ||
		strings.Contains(out.String(), "create address") || !strings.Contains(out.String(), "Nothing was changed in Jira Assets") ||
		!strings.Contains(errout.String(), "No object type is mapped for: address") || len(stub.created) != 0 {
		t.Fatalf("a dry run printed:\n%s\n%s\nand created %v", out.String(), errout.String(), stub.created)
	}

	out.Reset()
	req.apply = true
	if err := exportToSystem(ctx, g, catalog, root, req, d); err != nil {
		t.Fatal(err)
	}
	created := strings.Join(stub.created, " ")
	if !strings.Contains(out.String(), "Created ") || !strings.Contains(created, "owasp.org") ||
		strings.Contains(created, "www.owasp.org") || strings.Contains(created, "203.0.113") {
		t.Errorf("applied:\n%s\ncreated: %s", out.String(), created)
	}

	out.Reset()
	errout.Reset()
	d = delivery{format: export.FormatJSONL, out: &out, errout: &errout}
	req = exportRequest{operation: "export-reconcile", from: jiraAssetsName, system: assetsSystem(t, stub)}
	if err := exportReconcile(ctx, g, catalog, root, req, time.Time{}, d); err != nil {
		t.Fatal(err)
	}
	records := out.String()
	if !strings.Contains(errout.String(), "Compared Jira Assets with what Amass holds for owasp.org") ||
		!strings.Contains(records, `"reason":"retired_but_seen","kind":"name","asset":"portal.owasp.org"`) ||
		!strings.Contains(records, `"difference":"not_seen","reason":"never","kind":"name","asset":"unseen.owasp.org"`) {
		t.Errorf("summary:\n%s\nrecords:\n%s", errout.String(), records)
	}

	if _, _, err := req.system.writeFiles(t.TempDir(), inventory.Held{}); err == nil ||
		!strings.Contains(err.Error(), "-format csv") {
		t.Errorf("files for Jira Assets: %v", err)
	}
}

// Jira Assets is made from its settings: a mapping for each kind that
// names an object type, and the account's email address and token.
func TestNewJiraAssetsSystem(t *testing.T) {
	settings := map[string]string{"url": "https://assets.example/jsm/assets/workspace/w/v1", "name_type": "7",
		"address_type": "8", "address_attribute": "IP Address", "status_attribute": "Status", "source": "Amass",
		"version_attribute": "Version", "expires_attribute": "Valid to"}
	stored := map[string]string{"username": "amass@acme.example", "apikey": "tok"}
	secret := func(source, field string) (string, error) {
		if source != jiraAssetsSource {
			return "", nil
		}
		return stored[field], nil
	}
	made, err := newJiraAssetsSystem(settings, secret, true)
	if err != nil {
		t.Fatal(err)
	}
	ja := made.(jiraAssetsSystem)
	if len(ja.opt.Mappings) != 2 || ja.opt.Mappings[0].Kind != inventory.Name || ja.opt.Mappings[1].TypeID != "8" ||
		ja.opt.Mappings[1].Attribute != "IP Address" || ja.opt.StatusAttribute != "Status" || ja.opt.Source != "Amass" ||
		ja.opt.VersionAttribute != "Version" || ja.opt.ExpiresAttribute != "Valid to" || ja.api == nil || made.label() != "Jira Assets" {
		t.Errorf("made: %+v", ja)
	}
	delete(stored, "apikey")
	if _, err := newJiraAssetsSystem(settings, secret, true); err == nil ||
		!strings.Contains(err.Error(), "amass secrets set -set export Jira-Assets username") {
		t.Errorf("no token: %v", err)
	}
	settings["person_type"] = "9"
	if _, err := newJiraAssetsSystem(settings, secret, false); err == nil || !strings.Contains(err.Error(), "not person_type") {
		t.Errorf("a kind that is not one: %v", err)
	}
	if strings.Join(systemNames(), " ") != "jira-assets netbox servicenow" {
		t.Errorf("systems: %v", systemNames())
	}
}
