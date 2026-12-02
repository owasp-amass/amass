// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package http

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A client that reads an answer whole gets at most the limit, and a
// document cut there does not decode.
func TestLimitBodies(t *testing.T) {
	long := `{"names":["` + strings.Repeat("a", 4096) + `"]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/long" {
			_, _ = io.WriteString(w, long)
			return
		}
		_, _ = io.WriteString(w, `{"names":["a"]}`)
	}))
	t.Cleanup(srv.Close)

	client := &http.Client{Transport: LimitBodies(http.DefaultTransport, 1024)}
	read := func(path string) []byte {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()

		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	var doc struct {
		Names []string `json:"names"`
	}
	if b := read("/short"); json.Unmarshal(b, &doc) != nil || len(doc.Names) != 1 {
		t.Errorf("an answer within the limit was changed: %q", b)
	}
	b := read("/long")
	if len(b) != 1024 {
		t.Errorf("read %d bytes of a longer answer, want the limit of 1024", len(b))
	}
	if json.Unmarshal(b, &doc) == nil {
		t.Error("an answer cut at the limit decoded")
	}
}
