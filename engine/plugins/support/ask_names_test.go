// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/net/pacer"
	dbt "github.com/owasp-amass/asset-db/types"
	oamdns "github.com/owasp-amass/open-asset-model/dns"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func withStatus(code int) func() (*http.Response, error) {
	return func() (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("[]"))}, nil
	}
}

func withError(err error) func() (*http.Response, error) {
	return func() (*http.Response, error) { return nil, err }
}

// A source is asked about a domain once in its TTL when it answers. One that
// fails is asked again after each wait, one that nothing answers at only in
// the next run, and neither counts as asked. The session names a source
// that gave no answer until it gives one.
func TestAskNames(t *testing.T) {
	waits := nameRetries
	nameRetries = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond}
	defer func() { nameRetries = waits }()

	bad, ok := withStatus(http.StatusBadGateway), withStatus(http.StatusOK)
	for _, c := range []struct {
		name    string
		answers []func() (*http.Response, error) // the last is given from then on
		asked   int32
		marked  bool
	}{
		{"answers", []func() (*http.Response, error){ok}, 1, true},
		{"has nothing", []func() (*http.Response, error){withStatus(http.StatusNotFound)}, 1, true},
		{"denies the key", []func() (*http.Response, error){withStatus(http.StatusUnauthorized)}, 1, true},
		{"fails once", []func() (*http.Response, error){bad, ok}, 2, true},
		{"keeps failing", []func() (*http.Response, error){bad}, 3, false},
		{"times out", []func() (*http.Response, error){withError(context.DeadlineExceeded), ok}, 2, true},
		{"refuses connections", []func() (*http.Response, error){withError(errors.New("connect: connection refused"))}, 1, false},
		{"has no address", []func() (*http.Response, error){withError(&net.DNSError{Err: "no such host", IsNotFound: true})}, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			sess := plugintest.NewSession(t)
			sess.TTL(60)
			ent := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
			e := &et.Event{Name: "example.com", Entity: ent, Session: sess}
			src := &et.Source{Name: "Test-Names", Confidence: 80}

			var asked atomic.Int32
			client := &http.Client{Transport: pacer.New().Transport(roundTrip(func(*http.Request) (*http.Response, error) {
				n := int(asked.Add(1)) - 1
				return c.answers[min(n, len(c.answers)-1)]()
			}))}
			var check func(*et.Event) error
			check = func(e *et.Event) error {
				return AskNames(e, src.Name, src, check, func(e *et.Event) []*dbt.Entity {
					req, _ := http.NewRequestWithContext(e.Session.Ctx(), http.MethodGet, "https://names.example.net/", nil)
					// as the plugins do, the error is dropped
					if resp, err := client.Do(req); err == nil {
						_ = resp.Body.Close()
					}
					return nil
				})
			}
			if err := check(e); err != nil {
				t.Fatal(err)
			}
			if !c.marked || c.asked > 1 {
				if got := sess.Stats().UnansweredSources; !slices.Equal(got, []string{src.Name}) {
					t.Errorf("after the failure the session names %v", got)
				}
			}
			for deadline := time.Now().Add(5 * time.Second); sess.Stats().Background() > 0 && time.Now().Before(deadline); {
				time.Sleep(5 * time.Millisecond)
			}

			if n := asked.Load(); n != c.asked {
				t.Errorf("asked %d times, want %d", n, c.asked)
			}
			if got := AssetMonitoredWithinTTL(sess, ent, src, time.Now().Add(-time.Hour)); got != c.marked {
				t.Errorf("counts as looked up: %v, want %v", got, c.marked)
			}
			if silent := len(sess.Stats().UnansweredSources) == 1; silent == c.marked {
				t.Errorf("at the end the session names %v", sess.Stats().UnansweredSources)
			}
			// once looked up, it is not asked again within its TTL
			_ = check(e)
			if n := asked.Load(); c.marked && n != c.asked {
				t.Errorf("asked again within its TTL")
			}
		})
	}
}

// A lookup the pacer put off is not counted as made, and the handler's
// caller, which calls it again, is told.
func TestAskNamesTellsOfARequestPutOff(t *testing.T) {
	sess := plugintest.NewSession(t)
	sess.TTL(60)
	ent := sess.Asset(t, &oamdns.FQDN{Name: "example.com"})
	src := &et.Source{Name: "Test-Names", Confidence: 80}
	told := 0
	ctx := pacer.WithNotice(sess.Ctx(), func(*pacer.PutOff) { told++ })
	e := &et.Event{Name: "example.com", Entity: ent, Session: askSession{Session: sess, ctx: ctx}}

	check := func(*et.Event) error { t.Error("the source was asked again besides"); return nil }
	if err := AskNames(e, src.Name, src, check, func(e *et.Event) []*dbt.Entity {
		pacer.Notify(e.Session.Ctx(), &pacer.PutOff{Host: "names.example.net", Reason: pacer.PutOffPaused})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if told != 1 || AssetMonitoredWithinTTL(sess, ent, src, time.Now().Add(-time.Hour)) {
		t.Errorf("told %d times; the lookup must not count as made", told)
	}
}
