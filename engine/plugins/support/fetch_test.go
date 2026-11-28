// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

// A refused request is logged with its status, host and path, never its
// query; a 404 is an answer and is not logged.
func TestFetchBodyLogsFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	sess := plugintest.NewSession(t)
	var buf bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&buf, nil)))
	e := &et.Event{Session: sess}

	if _, err := FetchBody(e, srv.URL+"/search?q=g:org.example&key=SECRETKEY", nil, 0); err == nil {
		t.Fatal("a 503 was taken as an answer")
	}
	out := buf.String()
	if !strings.Contains(out, "source request failed") || !strings.Contains(out, "status=503") ||
		!strings.Contains(out, "/search") {
		t.Errorf("the refusal was not logged: %s", out)
	}
	if strings.Contains(out, "SECRETKEY") {
		t.Errorf("the query was logged: %s", out)
	}

	buf.Reset()
	if _, err := FetchBody(e, srv.URL+"/missing", nil, 0); err == nil {
		t.Fatal("a 404 was taken as an answer")
	}
	if buf.Len() != 0 {
		t.Errorf("a 404 was logged: %s", buf.String())
	}
}
