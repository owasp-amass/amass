// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package opencti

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

const testToken = "not-a-real-token"

// fakePlatform answers as OpenCTI's GraphQL endpoint does: a push from a
// connector it does not know is refused with 200 and errors.
type fakePlatform struct {
	mu         sync.Mutex
	registered map[string]map[string]any
	bundles    []map[string]any
}

func (f *fakePlatform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/graphql" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"errors":[{"message":"You must be logged in to do this.","extensions":{"code":"AUTH_REQUIRED"}}]}`)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	_ = json.Unmarshal(body, &req)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.Contains(req.Query, "me { id }"):
		_, _ = fmt.Fprint(w, `{"data":{"me":{"id":"u1"}}}`)
	case strings.Contains(req.Query, "registerConnector(input: $input)"):
		input, _ := req.Variables["input"].(map[string]any)
		id, _ := input["id"].(string)
		f.registered[id] = input
		_, _ = fmt.Fprintf(w, `{"data":{"registerConnector":{"id":%q}}}`, id)
	case strings.Contains(req.Query, "stixBundlePush(connectorId: $connectorId, bundle: $bundle)"):
		id, _ := req.Variables["connectorId"].(string)
		if _, ok := f.registered[id]; !ok {
			_, _ = fmt.Fprint(w, `{"errors":[{"message":"Invalid bundle","extensions":{"code":"FUNCTIONAL_ERROR"}}],"data":null}`)
			return
		}
		raw, _ := req.Variables["bundle"].(string)
		var bundle map[string]any
		if err := json.Unmarshal([]byte(raw), &bundle); err != nil {
			_, _ = fmt.Fprint(w, `{"errors":[{"message":"Invalid bundle"}]}`)
			return
		}
		f.bundles = append(f.bundles, bundle)
		_, _ = fmt.Fprint(w, `{"data":{"stixBundlePush":true}}`)
	default:
		_, _ = fmt.Fprint(w, `{"errors":[{"message":"Unknown query"}]}`)
	}
}

func testClient(t *testing.T, settings map[string]string, token string) (*Client, *fakePlatform) {
	t.Helper()
	f := &fakePlatform{registered: map[string]map[string]any{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	if settings == nil {
		settings = map[string]string{}
	}
	settings["url"] = srv.URL
	c, err := New(settings, token)
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	return c, f
}

func objects(n int) []json.RawMessage {
	out := make([]json.RawMessage, n)
	for i := range out {
		out[i] = json.RawMessage(fmt.Sprintf(`{"type":"domain-name","spec_version":"2.1","id":"domain-name--%08d-0000-4000-8000-000000000000","value":"h%d.owasp.org"}`, i, i))
	}
	return out
}

// Amass registers once as an external import connector, and pushes the
// objects in bundles of a thousand, all pending.
func TestAddRegistersAndPushesInParts(t *testing.T) {
	c, f := testClient(t, nil, testToken)
	res, err := c.Add(context.Background(), objects(2500))
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 2500 || res.Pending != 2500 || res.Requests != 3 || res.Stored != 0 {
		t.Errorf("%+v", res)
	}
	input := f.registered[DefaultConnectorID]
	if len(f.registered) != 1 || input["type"] != "EXTERNAL_IMPORT" || input["name"] != "OWASP Amass" ||
		input["auto"] != false {
		t.Errorf("registered %v", f.registered)
	}
	if len(f.bundles) != 3 || len(f.bundles[0]["objects"].([]any)) != 1000 ||
		len(f.bundles[2]["objects"].([]any)) != 500 || f.bundles[0]["type"] != "bundle" ||
		!strings.HasPrefix(f.bundles[0]["id"].(string), "bundle--") || f.bundles[0]["id"] == f.bundles[1]["id"] {
		t.Errorf("bundles: %d", len(f.bundles))
	}
	// a second push in the same run does not register again
	if _, err := c.Add(context.Background(), objects(1)); err != nil || len(f.bundles) != 4 {
		t.Errorf("%v %d", err, len(f.bundles))
	}
}

func TestRefusalsSayWhatOpenCTISaid(t *testing.T) {
	c, _ := testClient(t, nil, "wrong-token")
	_, err := c.Add(context.Background(), objects(1))
	if err == nil || !strings.Contains(err.Error(), "AUTH_REQUIRED You must be logged in") ||
		strings.Contains(err.Error(), "wrong-token") {
		t.Errorf("%v", err)
	}
	c, _ = testClient(t, map[string]string{"connector_id": "0f379089-4141-4064-9963-bcc916097718"}, testToken)
	c.registered = true // a connector OpenCTI does not know
	if _, err := c.Add(context.Background(), objects(1)); err == nil || !strings.Contains(err.Error(), "Invalid bundle") {
		t.Errorf("%v", err)
	}
	if res, err := c.Add(context.Background(), nil); err != nil || res.Requests != 0 {
		t.Errorf("nothing to push: %+v %v", res, err)
	}
}

func TestNew(t *testing.T) {
	for name, c := range map[string]struct {
		settings map[string]string
		token    string
		want     string
	}{
		"no url":       {map[string]string{}, testToken, "lacks url"},
		"in the clear": {map[string]string{"url": "http://opencti.acme.example"}, testToken, "url"},
		"no token":     {map[string]string{"url": "https://opencti.acme.example"}, "", "amass secrets set"},
		"bad id":       {map[string]string{"url": "https://opencti.acme.example", "connector_id": "amass"}, testToken, "not a UUID"},
	} {
		if _, err := New(c.settings, c.token); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c, err := New(map[string]string{"url": "https://opencti.acme.example/graphql/"}, testToken)
	if err != nil || c.endpoint != "https://opencti.acme.example/graphql" {
		t.Errorf("%v %+v", err, c)
	}
	if id := newUUID(); !uuidPattern.MatchString(id) || id[14] != '4' {
		t.Errorf("uuid %s", id)
	}
}

func TestCheck(t *testing.T) {
	c, f := testClient(t, nil, testToken)
	if err := c.Check(context.Background()); err != nil || len(f.registered) != 0 || len(f.bundles) != 0 {
		t.Errorf("%v %v %v", err, f.registered, f.bundles)
	}
	c, _ = testClient(t, nil, "wrong-token")
	if err := c.Check(context.Background()); err == nil || !strings.Contains(err.Error(), "AUTH_REQUIRED") {
		t.Errorf("%v", err)
	}
}
