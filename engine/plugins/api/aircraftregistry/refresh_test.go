// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package aircraftregistry

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/amass/v6/engine/plugins/plugintest"
	et "github.com/owasp-amass/amass/v6/engine/types"
	"github.com/owasp-amass/asset-db/repository"
	dbt "github.com/owasp-amass/asset-db/types"
)

// A download that fails is logged, leaves the organization to be asked again
// and is not tried again at once. Past the refresh time the registry is
// downloaded anew, and when that fails the older copy is used.
func TestFailedDownloadAndRefresh(t *testing.T) {
	srv := &faa{status: http.StatusServiceUnavailable, data: registryZip(t, row{name: "ACME WIDGETS INC"})}
	sess := registrySession(t, srv)
	var log bytes.Buffer
	sess.SetLog(slog.New(slog.NewTextHandler(&log, nil)))
	p := newRegistry(t.TempDir())
	clock := time.Now()
	p.now = func() time.Time { return clock }

	acme := ownOrg(t, sess, "Acme Widgets")
	for range 2 {
		if got := look(t, p, sess, acme); len(got) != 0 {
			t.Errorf("dispatched %v without the registry", got)
		}
	}
	if marked(p, sess, acme) || !strings.Contains(log.String(), "could not be read") {
		t.Error("a failed download was marked as asked, or not logged")
	}
	if srv.asked() != 1 || len(files(t, p.dir)) != 0 {
		t.Errorf("asked %d times, and left %v", srv.asked(), files(t, p.dir))
	}

	srv.status = 0
	clock = clock.Add(retryAfter)
	if got := look(t, p, sess, acme); len(got) != 1 || !marked(p, sess, acme) {
		t.Errorf("dispatched %v once the registry could be had", got)
	}

	// the refresh time passes
	clock = clock.Add(time.Duration(loadRules().RefreshDays) * 24 * time.Hour)
	srv.status = http.StatusServiceUnavailable
	other := registrySession(t, srv)
	if got := look(t, p, other, ownOrg(t, other, "Acme Widgets")); len(got) != 1 {
		t.Errorf("dispatched %v from the older copy", got)
	}
	srv.waitAsked(t, 3)
	idle(t, p)
	if got := look(t, p, other, ownOrg(t, other, "Example Holdings")); len(got) != 0 || srv.asked() != 3 {
		t.Errorf("dispatched %v, after %d requests", got, srv.asked())
	}
}

// idle waits until no download is under way.
func idle(t *testing.T, p *registry) {
	t.Helper()
	eventually(t, "end to the download", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.running == nil
	})
}

// lookAside looks the organization up beside the test, and sends what was
// dispatched once the plugin returns.
func lookAside(t *testing.T, p *registry, sess *plugintest.Session, orgent *dbt.Entity) <-chan []string {
	done := make(chan []string, 1)
	go func() {
		d := &plugintest.Dispatcher{}
		if err := p.check(&et.Event{Entity: orgent, Session: sess, Dispatcher: d}, p.name+"-Handler"); err != nil {
			t.Error(err)
		}
		done <- d.Names()
	}()
	return done
}

// returned waits for a lookAside, for less long than the download's client
// would wait for its server.
func returned(t *testing.T, what string, done <-chan []string) []string {
	t.Helper()
	select {
	case got := <-done:
		return got
	case <-time.After(5 * time.Second):
		t.Fatalf("%s still waits", what)
		return nil
	}
}

// A copy past the refresh time does not answer while a newer one is on its way:
// the answer is trusted for the TTL, and a sale the older copy does not have
// would be hidden until then.
func TestOlderCopyDoesNotHideASale(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})}
	p := newRegistry(t.TempDir())
	sess := registrySession(t, srv)
	if got := look(t, p, sess, ownOrg(t, sess, "Acme Widgets")); len(got) != 1 {
		t.Fatalf("dispatched %v", got)
	}

	// the aircraft was sold since, and the download takes a while
	p.now = func() time.Time { return time.Now().Add(time.Duration(loadRules().RefreshDays) * 24 * time.Hour) }
	srv.hold = make(chan struct{})
	srv.data = registryZip(t, row{name: "EXAMPLE HOLDINGS INC"})
	var asking []<-chan []string
	for range 2 {
		s := registrySession(t, srv)
		asking = append(asking, lookAside(t, p, s, ownOrg(t, s, "Acme Widgets")))
	}
	srv.waitAsked(t, 2)
	eventually(t, "both sessions waiting", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.running != nil && p.running.asking == 2
	})
	close(srv.hold)
	for _, done := range asking {
		if got := returned(t, "a session with an older copy", done); len(got) != 0 {
			t.Errorf("dispatched %v, which the new copy gives to another company", got)
		}
	}
	idle(t, p)
	if srv.asked() != 2 {
		t.Errorf("the registry was downloaded %d times, want once more", srv.asked())
	}
}

// failingEdges is a database that fails to read an entity's relations.
type failingEdges struct{ repository.Repository }

func (failingEdges) OutgoingEdges(context.Context, *dbt.Entity, time.Time, ...string) ([]*dbt.Edge, error) {
	return nil, errors.New("the database did not answer in time")
}

// An organization whose stored aircraft cannot be read is asked about again:
// one of them may be sold, which was not looked at.
func TestUnreadAircraftLeaveTheOrganizationUnmarked(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "EXAMPLE HOLDINGS INC"})}
	p := newRegistry(t.TempDir())
	sess := registrySession(t, srv)
	orgent := ownOrg(t, sess, "Acme Widgets")
	db := sess.DB()
	sess.WrapDB(func(r repository.Repository) repository.Repository { return failingEdges{r} })
	look(t, p, sess, orgent)
	sess.WrapDB(func(repository.Repository) repository.Repository { return db })
	if marked(p, sess, orgent) {
		t.Error("the organization is marked as asked, though its aircraft were not read")
	}
	look(t, p, sess, orgent)
	if !marked(p, sess, orgent) {
		t.Error("the organization is not marked once they were")
	}
}

// Without the registry, an organization's stored aircraft are still sent on.
func TestStoredAircraftWithoutTheRegistry(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"})}
	sess := registrySession(t, srv)
	orgent := ownOrg(t, sess, "Acme Widgets")
	stored := look(t, newRegistry(t.TempDir()), sess, orgent)

	srv = &faa{status: http.StatusServiceUnavailable}
	later := laterSession(t, sess, srv, orgent, true)
	if got := look(t, newRegistry(t.TempDir()), later, orgent); len(got) != 1 || !slices.Equal(got, stored) {
		t.Errorf("dispatched %v without the registry, want %v", got, stored)
	}
}

// Without a copy a session waits for the download for as long as it lives, and
// the download goes on for the others when the one that started it ends.
func TestDownloadOutlivesItsSession(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"}), hold: make(chan struct{})}
	p := newRegistry(t.TempDir())
	first, second := registrySession(t, srv), registrySession(t, srv)
	started := lookAside(t, p, first, ownOrg(t, first, "Acme Widgets"))
	srv.waitAsked(t, 1)
	waiting := lookAside(t, p, second, ownOrg(t, second, "Acme Widgets"))
	eventually(t, "second session waiting", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.running != nil && p.running.asking == 2
	})

	first.Kill()
	if got := returned(t, "the session that was killed", started); len(got) != 0 {
		t.Errorf("the session that was killed dispatched %v", got)
	}
	eventually(t, "end to the first session's share", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.running != nil && p.running.asking == 1
	})
	close(srv.hold)
	if got := returned(t, "the second session", waiting); len(got) != 1 {
		t.Errorf("the second session dispatched %v", got)
	}
	idle(t, p)
	if srv.asked() != 1 {
		t.Errorf("the registry was downloaded %d times", srv.asked())
	}
}

// A download no session waits for any more is given up, which is no failure of
// the server's: the next session starts it again.
func TestAbandonedDownload(t *testing.T) {
	srv := &faa{data: registryZip(t, row{name: "ACME WIDGETS INC"}), hold: make(chan struct{})}
	p := newRegistry(t.TempDir())
	first := registrySession(t, srv)
	started := lookAside(t, p, first, ownOrg(t, first, "Acme Widgets"))
	srv.waitAsked(t, 1)
	first.Kill()
	returned(t, "the session that was killed", started)
	idle(t, p)

	srv.hold = nil
	second := registrySession(t, srv)
	if got := look(t, p, second, ownOrg(t, second, "Acme Widgets")); len(got) != 1 || srv.asked() != 2 {
		t.Errorf("dispatched %v after %d requests", got, srv.asked())
	}
}

// A download laid out another way is reported, not misread.
func TestChangedLayout(t *testing.T) {
	company := row{name: "ACME WIDGETS INC"}.String()
	for what, tables := range map[string]map[string]string{
		"no master table":    {"ACFTREF.txt": referenceTable},
		"no reference table": {"MASTER.txt": masterHeader + company},
		"an empty table":     {"ACFTREF.txt": referenceTable, "MASTER.txt": ""},
		"a renamed column": {"ACFTREF.txt": referenceTable,
			"MASTER.txt": strings.Replace(masterHeader, "TYPE REGISTRANT", "OWNER KIND", 1) + company},
		"another column in the rows": {"ACFTREF.txt": referenceTable,
			"MASTER.txt": masterHeader + "NEW," + company},
	} {
		data := zipOf(t, tables)
		if kept, _, err := readRegistry(bytes.NewReader(data), int64(len(data)), time.Now()); err == nil {
			t.Errorf("%s: kept %+v", what, kept)
		}
	}
	if _, _, err := readRegistry(strings.NewReader("not a zip"), 9, time.Now()); err == nil {
		t.Error("what is no archive was read")
	}
}
