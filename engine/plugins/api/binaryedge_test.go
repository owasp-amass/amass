// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"golang.org/x/time/rate"
)

// A page's request context is released before the next page is asked for,
// rather than held with its timer until the last one.
func TestBinaryEdgeReleasesEachPagesContext(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Scope().AddDomain("example.com")
	web := sess.Web()
	// without the test client's own timeout, a request carries the context
	// the plugin made
	sess.Clients().General = &http.Client{Transport: web}

	var pages []context.Context
	web.Handle("GET api.binaryedge.io/v2/query/domains/subdomain/", func(w http.ResponseWriter, r *http.Request) {
		for i, ctx := range pages {
			if ctx.Err() == nil {
				t.Errorf("the context of page %d is held while page %d is asked for", i+1, len(pages)+1)
			}
		}
		pages = append(pages, r.Context())
		_, _ = io.WriteString(w, `{"page":`+r.URL.Query().Get("page")+
			`,"pagesize":1,"total":2,"events":["www.example.com"]}`)
	})

	be := NewBinaryEdge().(*binaryEdge)
	be.rlimit = rate.NewLimiter(rate.Inf, 1)
	be.query(&et.Event{Session: sess, Dispatcher: &plugintest.Dispatcher{}}, "example.com", []string{"key"})
	if len(pages) != 3 {
		t.Errorf("%d pages were asked for, want 3", len(pages))
	}
}
