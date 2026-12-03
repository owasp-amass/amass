// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
	"golang.org/x/time/rate"
)

// Every federation lookup is logged: one that fails with its status, and
// one that answers with how many sibling domains the answer held, none
// included.
func TestFederationLogsOutcome(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(1440)
	var logs bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&logs, nil)))

	var answer atomic.Value
	answer.Store("")
	sess.Web().Handle("POST autodiscover-s.outlook.com/autodiscover/autodiscover.svc",
		func(w http.ResponseWriter, _ *http.Request) {
			body := answer.Load().(string)
			if body == "" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, body)
		})

	p := newIdentity("Microsoft-Identity", kindMicrosoft)
	p.rlimit = rate.NewLimiter(rate.Inf, 1)
	apex := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	e := &et.Event{Session: sess, Entity: apex}

	p.federation(e, apex, "example.com")
	if out := logs.String(); !strings.Contains(out, "tenant federation lookup failed") ||
		!strings.Contains(out, "status=503") {
		t.Fatalf("the failure was not logged with its status:\n%s", out)
	}

	// the asked domain alone, as Exchange Online answers since 2025
	answer.Store(`<Response><Domains><Domain>example.com</Domain></Domains></Response>`)
	p.federation(e, apex, "example.com")
	if out := logs.String(); !strings.Contains(out, "tenant federation answered") ||
		!strings.Contains(out, "siblings=0") {
		t.Fatalf("an answer without siblings was not logged:\n%s", out)
	}

	answer.Store(`<Response><Domains><Domain>example.com</Domain><Domain>example.net</Domain></Domains></Response>`)
	p.federation(e, apex, "example.com")
	if out := logs.String(); !strings.Contains(out, "siblings=1") {
		t.Errorf("an answer with a sibling was not logged with its count:\n%s", out)
	}
}
