// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"net/http"
	"strings"
	"testing"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
)

// A robots.txt request is sent once a session: a second asker reads the
// kept answer, cut to its own limit, and one with a larger limit than a cut
// answer was read with asks again. A request that failed is not kept.
func TestFetchRobotsOncePerSession(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.Config().Active = true
	sess.Scope().AddDomain("example.com")
	e := &et.Event{Session: sess}
	body := "User-agent: *\nDisallow: /private\n" + strings.Repeat("# comment\n", 20)
	sess.Web().Reply("GET www.example.com/robots.txt", http.StatusOK, body)
	const u = "https://www.example.com/robots.txt"

	first, err := FetchRobots(e, "www.example.com", u, 1024)
	if err != nil || first.Status != 200 || string(first.Body) != body || first.Truncated {
		t.Fatalf("first %+v, %v", first, err)
	}
	small, err := FetchRobots(e, "www.example.com", u, 10)
	if err != nil || len(small.Body) != 10 || !small.Truncated || len(sess.Web().Requests()) != 1 {
		t.Fatalf("a second asker sent %v, read %+v (%v)", sess.Web().Requests(), small, err)
	}

	// a body cut at a small limit is read again for a larger one
	other := plugintest.NewSession(t)
	other.Config().Active = true
	other.Scope().AddDomain("example.com")
	other.Web().Reply("GET www.example.com/robots.txt", http.StatusOK, body)
	oe := &et.Event{Session: other}
	if a, err := FetchRobots(oe, "www.example.com", u, 10); err != nil || !a.Truncated {
		t.Fatalf("cut %+v, %v", a, err)
	}
	if a, err := FetchRobots(oe, "www.example.com", u, 1024); err != nil || string(a.Body) != body ||
		len(other.Web().Requests()) != 2 {
		t.Fatalf("larger limit: %+v, %v, requests %v", a, err, other.Web().Requests())
	}

	// a failed request is asked again
	down := plugintest.NewSession(t)
	down.Config().Active = true
	down.Scope().AddDomain("example.com")
	down.Web().Reply("GET www.example.com/robots.txt", http.StatusOK, body)
	down.Web().Down("www.example.com")
	de := &et.Event{Session: down}
	if _, err := FetchRobots(de, "www.example.com", u, 1024); err == nil {
		t.Fatal("a host that is down answered")
	}
	down.Web().Up("www.example.com")
	if a, err := FetchRobots(de, "www.example.com", u, 1024); err != nil || a.Status != 200 {
		t.Fatalf("after the host came back: %+v, %v", a, err)
	}

	// ProbeRobots reads through the same answers
	if b, err := ProbeRobots(e, "www.example.com", u, 1024); err != nil || string(b) != body ||
		len(sess.Web().Requests()) != 1 {
		t.Fatalf("ProbeRobots %q, %v, requests %v", b, err, sess.Web().Requests())
	}
	if _, err := ProbeRobots(e, "www.example.com", u, 10); err == nil || !Answered(err) {
		t.Errorf("a body over the limit: %v", err)
	}
}
