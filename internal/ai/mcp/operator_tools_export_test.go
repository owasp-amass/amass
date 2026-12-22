// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owasp-amass/amass/v5/config"
)

// export_check is the operator's: it checks what is set up as amass export
// check does, asks what can be asked with the stored key, and never says
// the key.
func TestExportCheckTool(t *testing.T) {
	misp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "right-key" || r.URL.Path != "/servers/getVersion" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"message":"Authentication failed."}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"version":"2.5.20"}`)
	}))
	defer misp.Close()
	t.Setenv("AMASS_SECRET_MISP_APIKEY", "right-key")
	t.Setenv("AMASS_SECRET_SLACK_SECRET", "https://hooks.acme.example/services/s3cret")

	fx := newOperatorFixture(t)
	fx.op.Collect.Config = func() (*config.Config, error) {
		cfg := config.NewConfig()
		cfg.Options[config.ExportOption] = map[string]interface{}{
			"misp": map[string]interface{}{"url": misp.URL},
		}
		return cfg, nil
	}

	if reader := toolNames(t, connect(t, fx.url, readerToken, nil)); reader[ToolExportCheck] {
		t.Error("a read-only connection may check the systems")
	}
	cs := connect(t, fx.url, operatorToken, nil)
	if !toolNames(t, cs)[ToolExportCheck] {
		t.Fatal("the operator lacks export_check")
	}

	var got struct {
		Summary string
		Systems []struct{ Name, Use, State, Detail string }
		Usable  int
		NotSet  []string `json:"others_not_set_up"`
	}
	text, isErr := call(t, cs, ToolExportCheck, map[string]any{})
	if isErr || json.Unmarshal([]byte(text), &got) != nil {
		t.Fatalf("check: %s", text)
	}
	states := map[string]string{}
	for _, s := range got.Systems {
		states[s.Name] = s.State
	}
	if states["misp"] != "ok" || states["slack"] != "ready" || len(got.NotSet) == 0 || !slices.Contains(got.NotSet, "jira") ||
		!strings.Contains(got.Summary, "are usable") {
		t.Errorf("everything set up: %s", text)
	}
	if strings.Contains(text, "right-key") || strings.Contains(text, "s3cret") {
		t.Errorf("a secret was said: %s", text)
	}

	// a system named is checked though it is not set up, and says what it lacks
	text, isErr = call(t, cs, ToolExportCheck, map[string]any{"systems": []string{" MISP", "opencti", "misp"}})
	if isErr || json.Unmarshal([]byte(text), &got) != nil || len(got.Systems) != 2 ||
		!strings.Contains(text, "not set up") ||
		got.Summary != "1 of the 2 systems checked is usable; 1 is not." {
		t.Errorf("named: %s", text)
	}

	// a wrong key is found out
	t.Setenv("AMASS_SECRET_MISP_APIKEY", "wrong-key")
	text, _ = call(t, cs, ToolExportCheck, map[string]any{"systems": []string{"misp"}})
	if !strings.Contains(text, "unreachable") || !strings.Contains(text, "Authentication failed") ||
		strings.Contains(text, "wrong-key") {
		t.Errorf("a wrong key: %s", text)
	}

	// a system it does not know, or an argument it does not take, is
	// refused, by the tool or by the protocol
	for _, args := range []map[string]any{{"systems": []string{"bogus"}}, {"system": "misp"}} {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: ToolExportCheck, Arguments: args})
		if err == nil && !res.IsError {
			t.Errorf("%v was taken", args)
		}
	}
}
