// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package crawl

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/owasp-amass/amass/v5/engine/plugins/leaks"
)

// A site tells every visitor's browser to ask for more than its pages: the
// scripts its pages load, and the addresses those scripts call for data.
// The crawler asks the ones on hosts in scope once more itself, as it asks
// a page, to read what their answers disclose: scripts and the answers of
// calls are where keys turn up. The scripts are those a page's HTML names
// (and, from a crawler that runs pages in a browser, those the browser
// loaded); only such a crawler gives calls (Rendered.Calls). Having that
// crawler keep every answer's body itself costs it most of its pages;
// asking the few addresses in scope does not.

// asked are the addresses met on the stored pages that are asked once the
// pages are stored: the calls, each as a page made it (its query included)
// under the address it is stored as, which has none, and the scripts, each
// as stored. Both are in the order met, without repeats.
type asked struct {
	calledAs  map[string]string
	calls     []string
	scripts   []string
	hasScript map[string]bool
}

// noteCall remembers a call as the page made it. The first form of an
// address is the one asked.
func (s *store) noteCall(made string) {
	stored, _, _ := strings.Cut(made, "?")
	limit := s.p.rules.MaxCallReads
	if made == "" || limit <= 0 || len(s.asked.calls) >= 4*limit {
		return
	}
	if _, ok := s.asked.calledAs[stored]; ok {
		return
	}
	if s.asked.calledAs == nil {
		s.asked.calledAs = map[string]string{}
	}
	s.asked.calledAs[stored] = made
	s.asked.calls = append(s.asked.calls, stored)
}

// noteScript remembers a script a stored page loads.
func (s *store) noteScript(raw string) {
	limit := s.p.rules.MaxScriptReads
	if raw == "" || limit <= 0 || len(s.asked.scripts) >= 4*limit || s.asked.hasScript[raw] {
		return
	}
	if s.asked.hasScript == nil {
		s.asked.hasScript = map[string]bool{}
	}
	s.asked.hasScript[raw] = true
	s.asked.scripts = append(s.asked.scripts, raw)
}

// readAsked asks the scripts and the calls of the stored pages: those on
// hosts in scope, over HTTPS on the default port, that the host's
// robots.txt allows, at most max_script_reads and max_call_reads of them
// (crawler.json). Each is asked once with a GET, paced like the other
// probes to its host. Its answer is stored on its address as a page's is,
// and an answer of one of call_types is read for the credentials and cloud
// identifiers it discloses; the body is not kept. It returns how many
// answers of each were read.
func (s *store) readAsked(ctx context.Context) (calls, scripts int) {
	if len(s.asked.calls) == 0 && len(s.asked.scripts) == 0 {
		return 0, 0
	}

	secrets := leaks.NewRecorder(s.p.name, s.p.source)
	fetchers := map[string]Fetcher{}
	robots := map[string]robotsRules{}
	// read asks the address made, stored as the address stored, and reports
	// whether it was asked and whether its answer was read
	read := func(made, stored string) (bool, bool) {
		u, err := url.Parse(made)
		if err != nil || u.Scheme != "https" || u.Port() != "" || s.tooLong(made) {
			return false, false
		}
		host := strings.ToLower(u.Hostname())
		if !s.inScope(host) {
			return false, false
		}
		if _, ok := fetchers[host]; !ok {
			robots[host], _ = s.p.robots(ctx, s, "https://"+host)
			fetchers[host] = s.p.fetcher(s.e, host)
		}
		if !robots[host].allows(u.RequestURI()) {
			return false, false
		}

		resp, err := fetchers[host](ctx, made, s.p.rules.MaxBytes)
		if err != nil || s.p.rules.Challenged(resp.Header) {
			return true, false
		}
		urlent := s.response(ctx, stored, host, resp.Status, resp.Header)
		if urlent == nil || resp.Status != http.StatusOK || !s.p.rules.ReadsCall(resp.ContentType) {
			return true, false
		}
		secrets.Record(s.e, urlent, string(resp.Body))
		return true, true
	}
	// each kind has its own number to ask, so that neither crowds the other out
	each := func(addresses []string, limit int, made func(string) string) int {
		n, done := 0, 0
		for _, stored := range addresses {
			if n >= limit || ctx.Err() != nil {
				break
			}
			was, ok := read(made(stored), stored)
			if was {
				n++
			}
			if ok {
				done++
			}
		}
		return done
	}

	scripts = each(s.asked.scripts, s.p.rules.MaxScriptReads, func(stored string) string { return stored })
	calls = each(s.asked.calls, s.p.rules.MaxCallReads, func(stored string) string { return s.asked.calledAs[stored] })
	s.callsRead += calls
	s.scriptsRead += scripts
	return calls, scripts
}

// ReadCalls asks the scripts and the calls of the pages the Recorder
// stored (readAsked), once the pages are stored, and returns how many
// answers were read.
func (r *Recorder) ReadCalls(ctx context.Context) int {
	calls, scripts := r.s.readAsked(ctx)
	return calls + scripts
}
