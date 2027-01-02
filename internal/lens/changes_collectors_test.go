// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package lens

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/internal/graph"
	"github.com/owasp-amass/amass/v6/internal/graph/graphtest"
)

// collectorsGraph stores one page answered to two crawlers in turn: the
// light one keeps Set-Cookie, the browser-based one does not.
func collectorsGraph(answers ...graph.Evidence) (graphtest.FakeGraph, graph.Asset) {
	page := graph.Asset{ID: "page", Type: "URL", Key: "https://www.owasp.org/",
		Content: map[string]any{"url": "https://www.owasp.org/", "path": "/"}}
	return graphtest.FakeGraph{Assets: map[string]graph.Asset{"page": page},
		EvidenceByID: map[string][]graph.Evidence{"page": answers}}, page
}

func collectorAnswer(collector string, status int, at time.Time, cookies ...string) graph.Evidence {
	headers := map[string][]string{"Server": {"nginx/1.24.0"}}
	if len(cookies) > 0 {
		headers["Set-Cookie"] = cookies
	}
	return graph.Evidence{Kind: httpResponseKind, Collector: collector, CreatedAt: at, LastSeen: at,
		Property: map[string]any{"status_code": status, "headers": headers}}
}

// One crawler's answer is not compared with the other's, a cookie no longer
// set neither lost nor gained its flags, and a change both crawlers saw on a
// day is one change.
func TestChangesCompareOneCollectorsAnswers(t *testing.T) {
	at := func(day, hour int) time.Time { return time.Date(2026, time.November, day, hour, 0, 0, 0, time.UTC) }
	g, page := collectorsGraph(
		collectorAnswer("light", 200, at(1, 1), "sid; Path=/"),
		collectorAnswer("browser", 200, at(1, 2)),
		collectorAnswer("light", 200, at(3, 1), "visitor; Path=/"),
		collectorAnswer("light", 200, at(4, 1)))
	if got := urlChanges(context.Background(), g, page, time.Time{}); len(got) != 0 {
		t.Errorf("changes between collectors: %+v", got)
	}

	g, page = collectorsGraph(
		collectorAnswer("light", 200, at(1, 1), "sid; Path=/"),
		collectorAnswer("browser", 200, at(1, 2)),
		collectorAnswer("light", 200, at(3, 1), "sid; Path=/; Secure; HttpOnly"),
		collectorAnswer("light", 404, at(5, 1)),
		collectorAnswer("browser", 404, at(5, 2)))
	got := urlChanges(context.Background(), g, page, time.Time{})
	if len(got) != 2 || !slices.Equal(got[0].Gained, []string{cookieFlags}) || got[1].Status != "200 -> 404" {
		t.Errorf("changes = %+v, want the cookie's flags gained and one status change", got)
	}
}

// The cookies a page sets are still judged when the latest answer stored is
// the browser-based crawler's, which carries none.
func TestLatestAnswerKeepsTheCookies(t *testing.T) {
	at := func(hour int) time.Time { return time.Date(2026, time.November, 1, hour, 0, 0, 0, time.UTC) }
	g, page := collectorsGraph(collectorAnswer("browser", 200, at(2)), collectorAnswer("light", 200, at(1), "sid; Path=/"))
	if r, ok := urlResponse(context.Background(), g, page); !ok || !r.insecureCookie() {
		t.Errorf("answer = %+v, want the light crawler's insecure cookie", r)
	}

	// a cookie the same crawler no longer gets is gone
	g, page = collectorsGraph(collectorAnswer("browser", 200, at(3)), collectorAnswer("light", 200, at(2)),
		collectorAnswer("light", 200, at(1), "sid; Path=/"))
	if r, ok := urlResponse(context.Background(), g, page); !ok || len(r.cookies()) != 0 {
		t.Errorf("answer = %+v, want no cookies", r)
	}
}
