// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// Package aircraftregistry reads the business aircraft registered to a company
// from the FAA's public aircraft registry: for an Organization in the target's
// footprint, it stores each jet or turboprop registered under its name as an
// aircraft registration (Organization --id--> Identifier), with what the
// registry says of the aircraft, and dispatches it. Where a company's aircraft
// go is one lead to a merger it has not announced; the registration is what
// such a source asks by, so it is dispatched in every run, not only when the
// registry is read. An aircraft the registry no longer lists for the
// organization is stored as formerly its own. Nothing here adds to the scope or
// creates an organization.
//
// The source is keyless and off unless the configuration names its
// transformation (Organization->FAA-Aircraft-Registry). The registry is one
// ZIP file, which also names private owners, so it is read once it is
// downloaded and dropped: only the rows of companies' business aircraft are
// written to disk, with a hash in place of each name, and those are used until
// the refresh time (see semantics/aircraft_registry.json).
package aircraftregistry

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/owasp-amass/amass/v5/engine/plugins/support"
	"github.com/owasp-amass/amass/v5/engine/plugins/support/org"
	et "github.com/owasp-amass/amass/v5/engine/types"
	"github.com/owasp-amass/amass/v5/internal/afmt"
	amassdb "github.com/owasp-amass/amass/v5/internal/db"
	"github.com/owasp-amass/amass/v5/internal/graph"
	"github.com/owasp-amass/amass/v5/internal/graph/oamrepo"
	"github.com/owasp-amass/amass/v5/internal/semantics"
	dbt "github.com/owasp-amass/asset-db/types"
	oam "github.com/owasp-amass/open-asset-model"
	oamgen "github.com/owasp-amass/open-asset-model/general"
	oamorg "github.com/owasp-amass/open-asset-model/org"
)

const (
	// keptFile holds the kept aircraft, in the plugin's directory. Its name
	// changes with its layout, and oldFiles are those of the layouts before,
	// the first of which held the registrants' names.
	keptFile = "company-aircraft-v2.json"
	oldFiles = "company-aircraft.json*"
	// rawPattern names the download while it is read.
	rawPattern = "download-*.zip"
	// downloadTimeout bounds the download (about 75 MB).
	downloadTimeout = 10 * time.Minute
	// retryAfter is how long after a failed download it is tried again: every
	// organization in the footprint would ask for it anew.
	retryAfter = 15 * time.Minute
	// recordTries and recordWait bound how often a record that does not read
	// as the last one is stored again: SQLite tells records apart by the second.
	recordTries = 4
	recordWait  = time.Second
)

type registry struct {
	name   string
	dir    string
	log    *slog.Logger
	source *et.Source
	now    func() time.Time

	// the aircraft read from the kept file, last modified at loadedAt, the
	// download under way, if any, and the last one that failed
	mu       sync.Mutex
	kept     index
	loadedAt int64
	running  *refreshRun
	failedAt time.Time
	failure  error

	// records is held while what an aircraft's last record says decides
	// whether another is stored
	records sync.Mutex
}

// refreshRun is a download of the registry under way. The sessions that asked
// for the registry share it, and it goes on while one of them lives.
type refreshRun struct {
	cancel context.CancelFunc
	asking int           // the calls it serves whose session has not ended
	leave  []func() bool // stop waiting for those sessions to end
	done   chan struct{} // closed once it is over, with err set
	err    error
}

// NewAircraftRegistry returns the FAA aircraft registry collector.
func NewAircraftRegistry() et.Plugin {
	return &registry{
		name: "FAA-Aircraft-Registry",
		dir:  filepath.Join(os.TempDir(), "amass-aircraft-registry"),
		// the regulator's own record, matched to the organization by name alone
		source: &et.Source{Name: "FAA-Aircraft-Registry", Confidence: 80},
		now:    time.Now,
	}
}

func (p *registry) Name() string { return p.name }

func (p *registry) Start(r et.Registry) error {
	p.log = r.Log().WithGroup("plugin").With("name", p.name)

	name := p.name + "-Handler"
	if err := r.RegisterHandler(&et.Handler{
		Plugin:       p,
		Name:         name,
		Position:     50,
		MaxInstances: support.MinHandlerInstances,
		Transforms:   []string{string(oam.Identifier)},
		EventType:    oam.Organization,
		Callback:     func(e *et.Event) error { return p.check(e, name) },
	}); err != nil {
		return err
	}

	p.log.Info("Plugin started")
	return nil
}

func (p *registry) Stop() { p.log.Info("Plugin stopped") }

func (p *registry) check(e *et.Event, handler string) error {
	o, ok := e.Entity.Asset.(*oamorg.Organization)
	if !ok || strings.TrimSpace(o.Name) == "" {
		return nil
	}
	if !e.Session.Config().NamesTransformation(string(oam.Organization), p.name) {
		return nil
	}
	// only the target's own organizations: not a vendor's, nor one that is
	// still a candidate
	if st := e.Session.Scope().StandingOf(e.Entity); st != et.InScope && st != et.StandingAdmitted {
		return nil
	}

	since, err := support.TTLStartTime(e.Session.Config(), string(oam.Organization), string(oam.Identifier), p.name)
	if err != nil {
		return err
	}

	logged := slog.Group("plugin", "name", p.name, "handler", handler)
	var own []*dbt.Entity
	if support.AssetMonitoredWithinTTL(e.Session, e.Entity, p.source, since) {
		held, _ := p.held(e, e.Entity, logged)
		for _, h := range held {
			own = append(own, h.ident)
		}
	} else {
		own = p.query(e, e.Entity, logged)
	}
	for _, ident := range own {
		org.DispatchIdentifier(e, ident)
	}
	return nil
}

// holding is an aircraft registration an organization holds, with the last
// record of the aircraft.
type holding struct {
	ident *dbt.Entity
	info  graph.AircraftInfo
}

// held returns the registrations stored for the organization that are still
// its own, as this source last said: not those of an aircraft it sold. It
// reports whether all of them could be read.
func (p *registry) held(e *et.Event, orgent *dbt.Entity, logged slog.Attr) ([]holding, bool) {
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), time.Minute)
	defer cancel()

	names := map[string]bool{}
	for _, n := range org.Names(e.Session, orgent) {
		names[semantics.OrgNameKey(n)] = true
	}
	delete(names, "")

	var out []holding
	all := true
	g := oamrepo.New(e.Session.DB(), e.Session.Config())
	// the graph tells an organization without identifiers from a failed read
	edges, err := g.Edges(ctx, orgent.ID, "out", "id", time.Time{})
	if err != nil {
		e.Session.Log().Error("failed to read the aircraft stored for the organization", "org",
			orgent.Asset.(*oamorg.Organization).Name, "error", err.Error(), logged)
		return nil, false
	}
	ids := make([]string, 0, len(edges))
	for _, edge := range edges {
		ids = append(ids, edge.ToID)
	}
	idents := amassdb.EntitiesByIds(ctx, e.Session.DB(), ids)
	for _, id := range ids {
		ident := idents[id]
		if ident == nil {
			e.Session.Log().Error("failed to read an identifier of the organization", "org",
				orgent.Asset.(*oamorg.Organization).Name, logged)
			all = false
			continue
		}
		if id, ok := ident.Asset.(*oamgen.Identifier); !ok || id.Type != graph.AircraftIdentifier {
			continue
		}
		info, own, err := graph.AircraftOf(ctx, g, ident.ID,
			func(registrant string) bool { return names[semantics.OrgNameKey(registrant)] })
		if err != nil {
			e.Session.Log().Error("failed to read what is stored of an aircraft", "registration",
				ident.Asset.(*oamgen.Identifier).ID, "error", err.Error(), logged)
			all = false
			continue
		}
		if own && info.Source == p.source.Name {
			out = append(out, holding{ident: ident, info: info})
		}
	}
	return out, all
}

// query looks the organization up in the registry, stores the aircraft
// registered to it and which of those it held no longer are, and returns the
// registrations that are its own. The organization is marked as asked once all
// of it is stored, so what a run that is stopped leaves out is asked for again.
// Without the registry, the registrations stored before are its own.
func (p *registry) query(e *et.Event, orgent *dbt.Entity, logged slog.Attr) []*dbt.Entity {
	kept, err := p.aircraft(e, logged)
	held, all := p.held(e, orgent, logged)
	if err != nil {
		e.Session.Log().Info("the aircraft registry could not be read", "error", err.Error(), logged)
		var own []*dbt.Entity
		for _, h := range held {
			own = append(own, h.ident)
		}
		return own
	}

	name := orgent.Asset.(*oamorg.Organization).Name
	// an aircraft is looked for under the name it was found by as well, which
	// may since have dropped out of the few that are searched
	names := org.SearchNames(e.Session, orgent)
	for _, h := range held {
		names = append(names, h.info.Registrant)
	}
	found, fleet := kept.lookup(names)

	for _, h := range held {
		listed := slices.ContainsFunc(found, func(a graph.AircraftInfo) bool {
			return a.Registration == h.info.Registration
		})
		if !listed && !e.Session.Done() {
			all = p.sold(e, orgent, h, logged) && all
		}
	}

	var own []*dbt.Entity
	switch most := loadRules().MaxAircraft; {
	case len(found) == 0:
	case fleet > most:
		// not marked: within the TTL, what was stored of a smaller fleet would
		// be sent on
		all = false
		e.Session.Log().Info("a charter, leasing or airline fleet: more aircraft are registered to the organization "+
			"than are taken for its own use", "org", name, "aircraft", fleet, "most", most, logged)
	default:
		for _, a := range found {
			if e.Session.Done() {
				break
			}
			if ident := p.store(e, orgent, a, logged); ident != nil {
				own = append(own, ident)
			}
		}
		all = all && len(own) == len(found)
		e.Session.Log().Info("aircraft registered to the organization", "org", name, "aircraft", len(own), logged)
	}
	if all && !e.Session.Done() {
		support.MarkAssetMonitored(e.Session, orgent, p.source)
	}
	return own
}

// store records an aircraft as a registration the organization holds, with
// what the registry says of it, and returns the Identifier, or nil when not
// all of it is stored.
func (p *registry) store(e *et.Event, orgent *dbt.Entity, a graph.AircraftInfo, logged slog.Attr) *dbt.Entity {
	ident, err := org.CreateOrgIdentifier(e.Session, orgent, graph.AircraftIdentifier, a.Registration, p.source)
	if err == nil && ident == nil {
		err = errors.New("the registration was not stored")
	}
	if err == nil {
		p.records.Lock()
		defer p.records.Unlock()
		a.Source = p.source.Name
		err = p.record(e, ident, a)
	}
	if err != nil {
		e.Session.Log().Error("failed to store the organization's aircraft", "registration", a.Registration,
			"error", err.Error(), logged)
		return nil
	}
	return ident
}

// sold records that an aircraft the organization held is no longer registered
// to it, and reports whether that is stored. When a company in the footprint
// bought it, the last record may name that one by now: that says as much, and a
// record of the sale after it would say that the buyer sold it.
func (p *registry) sold(e *et.Event, orgent *dbt.Entity, h holding, logged slog.Attr) bool {
	p.records.Lock()
	defer p.records.Unlock()

	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()
	_, own, err := graph.AircraftOf(ctx, oamrepo.New(e.Session.DB(), e.Session.Config()), h.ident.ID,
		func(registrant string) bool { return sameName(registrant, h.info.Registrant) })
	if err == nil && own {
		err = p.record(e, h.ident, graph.AircraftInfo{Registration: h.info.Registration,
			Registrant: h.info.Registrant, Former: true, Source: p.source.Name})
	}
	if err != nil {
		e.Session.Log().Error("failed to store that an aircraft is no longer the organization's", "registration",
			h.info.Registration, "error", err.Error(), logged)
		return false
	}
	if own {
		e.Session.Log().Info("an aircraft is no longer registered to the organization", "org",
			orgent.Asset.(*oamorg.Organization).Name, "registration", h.info.Registration, logged)
	}
	return true
}

// record stores what the registry says of an aircraft as the last record of
// it, which is the one readers trust. A record stored before is renewed by
// storing it again, but two seen in the same second are not told apart in
// SQLite, and PostgreSQL does not renew what the run has just seen. So the
// records are read back as a reader does, and the record is stored again while
// it is not the last. The caller holds p.records.
func (p *registry) record(e *et.Event, ident *dbt.Entity, info graph.AircraftInfo) error {
	value, err := graph.EncodeProperty(info)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.Session.Ctx(), 30*time.Second)
	defer cancel()

	g := oamrepo.New(e.Session.DB(), e.Session.Config())
	for try := 0; ; try++ {
		if _, err := e.Session.DB().CreateEntityProperty(ctx, ident, &oamgen.SimpleProperty{
			PropertyName: graph.AircraftProperty, PropertyValue: value, Source: p.source.Name}); err != nil {
			return err
		}
		found, err := graph.Aircraft(ctx, g, ident.ID)
		if err != nil {
			return err
		}
		if len(found) > 0 && found[0].Former == info.Former && sameName(found[0].Registrant, info.Registrant) {
			return nil
		}
		if try == recordTries-1 {
			return errors.New("another record of the aircraft is newer")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(recordWait):
		}
	}
}

// sameName reports whether two names are one organization's.
func sameName(a, b string) bool {
	key := semantics.OrgNameKey(a)
	return key != "" && key == semantics.OrgNameKey(b)
}

// aircraft returns the companies' business aircraft. When the kept file is
// missing or older than the refresh time, the registry is downloaded, once for
// every session that asks, each of which waits for as long as it lives. An
// older copy is used only when there is no newer one to be had: an answer is
// trusted for the TTL, and one from an older copy would hide a sale until then.
func (p *registry) aircraft(e *et.Event, logged slog.Attr) (index, error) {
	if err := os.MkdirAll(p.dir, 0o755); err != nil {
		return nil, err
	}

	for downloaded := false; ; {
		p.mu.Lock()
		kept, fresh, err := p.current()
		if !fresh && !downloaded {
			if p.running == nil && (p.failure == nil || p.now().Sub(p.failedAt) >= retryAfter) {
				p.start(e, logged)
			}
			if p.running != nil {
				p.join(e.Session)
			}
		}
		run, failure := p.running, p.failure
		p.mu.Unlock()
		if fresh || downloaded || run == nil {
			if kept != nil {
				return kept, nil
			}
			return nil, cmp.Or(failure, err)
		}

		select {
		case <-e.Session.Ctx().Done():
			return nil, e.Session.Ctx().Err()
		case <-run.done:
		}
		downloaded = run.err == nil
	}
}

// current returns the kept aircraft, read again when the kept file changed, and
// whether they are within the refresh time. The caller holds p.mu.
func (p *registry) current() (index, bool, error) {
	path := filepath.Join(p.dir, keptFile)
	fi, err := os.Stat(path)
	if err != nil {
		return nil, false, err
	}
	if p.kept == nil || fi.ModTime().UnixNano() != p.loadedAt {
		kept, err := readKept(path)
		if err != nil {
			// made anew
			_ = os.Remove(path)
			return nil, false, fmt.Errorf("%s: %w", keptFile, err)
		}
		p.kept, p.loadedAt = kept, fi.ModTime().UnixNano()
	}
	return p.kept, p.now().Sub(fi.ModTime()) < time.Duration(loadRules().RefreshDays)*24*time.Hour, nil
}

// start begins a download of the registry, on a context of its own, so it does
// not end with the session that happened to ask first. The caller holds p.mu
// and joins it.
func (p *registry) start(e *et.Event, logged slog.Attr) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(e.Session.Ctx()), downloadTimeout)
	run := &refreshRun{cancel: cancel, done: make(chan struct{})}
	p.running = run

	// a session that did not wait for it is not over before it is
	e.Session.Stats().AddBackground(1)
	go func() {
		defer support.Guard(e.Session, "aircraft registry: refreshing the register")
		defer e.Session.Stats().DoneBackground(1)
		defer cancel()

		err := p.refresh(ctx, e, logged)
		if err != nil {
			e.Session.Log().Debug("aircraft registry not refreshed", "error", err.Error(), logged)
		}

		p.mu.Lock()
		defer p.mu.Unlock()
		p.running, p.failure, p.failedAt = nil, err, p.now()
		// what the end of a session broke off says nothing of the FAA's
		// server: whoever still waits starts it again
		if errors.Is(ctx.Err(), context.Canceled) || e.Session.Done() {
			p.failure = nil
		}
		for _, stop := range run.leave {
			stop()
		}
		run.err = err
		close(run.done)
	}()
}

// join has the download under way serve the session too: it is given up when
// every session it serves has ended. The caller holds p.mu.
func (p *registry) join(sess et.Session) {
	run := p.running
	run.asking++
	run.leave = append(run.leave, context.AfterFunc(sess.Ctx(), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if run.asking--; run.asking == 0 {
			run.cancel()
		}
	}))
}

// refresh downloads the registry, writes the companies' business aircraft in
// it to the kept file, and drops the download, which names private owners.
func (p *registry) refresh(ctx context.Context, e *et.Event, logged slog.Attr) error {
	// what an earlier version kept, and a download that a killed run could
	// not remove: both hold names
	for _, pattern := range []string{oldFiles, rawPattern} {
		old, _ := filepath.Glob(filepath.Join(p.dir, pattern))
		for _, name := range old {
			_ = os.Remove(name)
		}
	}
	raw, err := os.CreateTemp(p.dir, rawPattern)
	if err != nil {
		return err
	}
	// an open file can be read without its name, so not even a run that is
	// killed leaves it behind; where the system refuses that, it is removed
	// once closed
	_ = os.Remove(raw.Name())
	defer func() {
		_ = raw.Close()
		_ = os.Remove(raw.Name())
	}()

	size, err := download(ctx, e, raw)
	if err != nil {
		return err
	}
	kept, rows, err := readRegistry(raw, size, p.now())
	if err != nil {
		return err
	}
	if err := writeKept(filepath.Join(p.dir, keptFile), kept); err != nil {
		return err
	}
	e.Session.Log().Info("aircraft registry read", "registrations", rows, "kept", len(kept), logged)
	return nil
}

// agent names the collector to the FAA, whose server refuses the name Go's
// HTTP client gives itself, and any name with a web address in it. That is
// why support.CachedDownload, which sends the former, is not used here.
var agent = "OWASP-Amass/" + strings.TrimPrefix(afmt.Version, "v")

// download writes the FAA's download to f, through the session's client, and
// returns its size.
func download(ctx context.Context, e *et.Event, f io.Writer) (int64, error) {
	r := loadRules()
	e.Session.NetSem().Acquire()
	defer e.Session.NetSem().Release()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.DataURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", agent)
	resp, err := support.BulkClient(e).Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s: status %s", r.DataURL, resp.Status)
	}

	n, err := io.Copy(f, io.LimitReader(resp.Body, r.MaxBytes+1))
	if err != nil {
		return 0, err
	}
	if n > r.MaxBytes {
		return 0, fmt.Errorf("%s: over the %d byte limit", r.DataURL, r.MaxBytes)
	}
	if n == 0 {
		return 0, errors.New("the aircraft registry's download is empty")
	}
	return n, nil
}
